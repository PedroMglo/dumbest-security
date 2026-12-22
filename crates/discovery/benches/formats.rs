//! Separate sealed process. Only a fixed aggregate check can reach the parent.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use data_encoding::BASE64URL_NOPAD;
    use ds_discovery::formats::{classify, Format};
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
        (
            b"kind: Secret\napiVersion: v1\nstringData: { marker: synthetic }",
            true,
        ),
        (
            b"kind: ConfigMap\napiVersion: v1\nstringData: { marker: synthetic }",
            false,
        ),
        (
            br#"<settings><servers><server><id>synthetic</id><password>fixture</password></server></servers></settings>"#,
            true,
        ),
        (
            br#"<settings><proxies><proxy><id>synthetic</id><password>${env.FIXTURE}</password></proxy></proxies></settings>"#,
            true,
        ),
        (
            br#"<settings><servers><server><id>synthetic</id><configuration><password>example</password></configuration></server></servers></settings>"#,
            false,
        ),
        (
            br#"<other><password>example</password></other>"#,
            true,
        ),
        (b"spring.datasource.password=${SYNTHETIC_DB_PASSWORD}", true),
        (b"service.smtp.password=synthetic-fixture", true),
        (b"service.smtp.timeout=synthetic-fixture", false),
        (b"service.smtp.password=fixture\nservice.smtp.password=duplicate", false),
    ];
    const EXTENDED: [usize; 4] = [14, 1, 11, 0];
    const REPEATS: usize = 10_000;
    const EXPECTED: [usize; 4] = [7, 1, 6, 0];
    const PATTERN_CASES: usize = 14;
    const PYTHON_REPEATS: usize = 2_000;
    const AWS_REPEATS: usize = 2_000;
    const GNUPG_REPEATS: usize = 2_000;
    const CARGO_REGISTRY_REPEATS: usize = 2_000;
    let python: &[(&[u8], Option<Format>)] = &[
        (include_bytes!("../../../fixtures/python-publishing-v1"), Some(Format::Pypirc)),
        (include_bytes!("../../../fixtures/python-package-indexes-v1"), Some(Format::PipIndexConfig)),
        (b"[pypi]\npassword=synthetic", Some(Format::Pypirc)),
        (b"[testpypi]\npassword=\n", Some(Format::Pypirc)),
        (b"[distutils]\nindex-servers=pypi", Some(Format::Pypirc)),
        (b"[global]\nindex_url=https://packages.example.invalid/simple", Some(Format::PipIndexConfig)),
        (b"[install]\nindex-url=https://user:${SYNTHETIC}@packages.example.invalid/simple", Some(Format::PipIndexConfig)),
        (b"[download]\nextra-index-url=\n  https://user:fixture@[2001:db8::1]:443/simple", Some(Format::PipIndexConfig)),
        (b"[service]\npassword=synthetic", None),
        (b"[app]\nindex-url=https://packages.example.invalid/simple", None),
        (b"[pypi]\npassword=synthetic\nPassword=duplicate", None),
        (b"[distutils]\nindex-servers=unknown\n[pypi]\npassword=synthetic", None),
        (b"[global]\nindex-url=https://user:%zz@packages.example.invalid/simple", None),
        (b"[global]\nindex-url=https://packages.example.invalid/simple\nindex_url=https://mirror.example.invalid/simple", None),
        (b"[DEFAULT]\npassword=synthetic\n[pypi]\nusername=fixture", None),
        (b"[Service]\nEnvironment=TOKEN=synthetic", None),
    ];
    let aws: &[(&[u8], bool)] = &[
        (
            include_bytes!("../../../fixtures/aws-shared-profile-v1"),
            true,
        ),
        (b"[sandbox]\naws_session_token=synthetic", true),
        (b"[profile sandbox]\nsso_session=synthetic", true),
        (b"[default]\ncredential_source=Environment", true),
        (b"aws_secret_access_key=synthetic", false),
        (b"[settings]\nsource_profile=synthetic", false),
        (b"[profile sandbox]\nregion=synthetic", false),
        (
            b"[default]\naws_session_token=one\nAWS_SESSION_TOKEN=two",
            false,
        ),
    ];
    let gnupg: &[(&[u8], Option<Format>)] = &[
        (
            include_bytes!("../../../fixtures/gnupg-options-v1"),
            Some(Format::GnuPgConfig),
        ),
        (
            include_bytes!("../../../fixtures/gnupg-agent-options-v1"),
            Some(Format::GnuPgAgentConfig),
        ),
        (
            b"no-default-keyring\ntrust-model pgp\n",
            Some(Format::GnuPgConfig),
        ),
        (
            b"default-cache-ttl 0\nenable-ssh-support\n",
            Some(Format::GnuPgAgentConfig),
        ),
        (b"quiet\nverbose\n", None),
        (b"Host synthetic\n  IdentityFile /synthetic/example\n", None),
        (b"keyring /synthetic/example\nmax-cache-ttl 100\n", None),
        (b"pinentry-program \"/synthetic/unfinished\n", None),
    ];
    let cargo_registry: &[(&[u8], bool)] = &[
        (
            include_bytes!("../../../fixtures/cargo-registry-credentials-v1"),
            true,
        ),
        (b"[registry]\ntoken = 'fixture'\n", true),
        (b"registries.sandbox.token = ''\n", true),
        (b"registry = { token = 'fixture' }", true),
        (b"[registry]\ncredential-provider = 'cargo:token'\n", false),
        (b"[registry]\ntoken = 5\n", false),
        (b"[unrelated]\ntoken = 'fixture'\n", false),
        (
            b"[registry]\ntoken = 'fixture'\ntoken = 'duplicate'\n",
            false,
        ),
    ];
    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("--sealed-cargo-registry") {
        let guard = guard.restrict_to_memory().unwrap();
        for _ in 0..CARGO_REGISTRY_REPEATS {
            for &(sample, expected) in cargo_registry {
                let format = classify(&guard, black_box(sample)).format;
                assert_eq!(format == Format::CargoRegistryCredentials, expected);
            }
        }
        return;
    }
    if mode.as_deref() == Some("--sealed-gnupg") {
        let guard = guard.restrict_to_memory().unwrap();
        for _ in 0..GNUPG_REPEATS {
            for &(sample, expected) in gnupg {
                let format = classify(&guard, black_box(sample)).format;
                let detected = matches!(format, Format::GnuPgConfig | Format::GnuPgAgentConfig)
                    .then_some(format);
                assert_eq!(detected, expected);
            }
        }
        return;
    }
    if mode.as_deref() == Some("--sealed-aws-profile") {
        let guard = guard.restrict_to_memory().unwrap();
        for _ in 0..AWS_REPEATS {
            for &(sample, expected) in aws {
                let format = classify(&guard, black_box(sample)).format;
                assert_eq!(format == Format::AwsSharedProfile, expected);
            }
        }
        return;
    }
    if mode.as_deref() == Some("--sealed-python-registry") {
        let guard = guard.restrict_to_memory().unwrap();
        for _ in 0..PYTHON_REPEATS {
            for &(sample, expected) in python {
                let format = classify(&guard, black_box(sample)).format;
                let detected =
                    matches!(format, Format::Pypirc | Format::PipIndexConfig).then_some(format);
                assert_eq!(detected, expected);
            }
        }
        return;
    }
    if mode.as_deref() == Some("--sealed-patterns") {
        let token = format!(
            "{}.{}.{}",
            BASE64URL_NOPAD.encode(br#"{"alg":"HS256"}"#),
            BASE64URL_NOPAD.encode(br#"{"sub":"synthetic"}"#),
            BASE64URL_NOPAD.encode(&[0x5a; 32])
        );
        let bearer = format!("Authorization: Bearer {token}");
        let trace = format!("A synthetic trace with token {token} and more text");
        let padded = format!("token {token}=");
        let patterns: [(&str, u8); PATTERN_CASES] = [
            (bearer.as_str(), 6),
            (trace.as_str(), 4),
            ("authorization: bEaReR synthetic-marker", 2),
            ("Authorization: Basic Zml4dHVyZTpzeW50aGV0aWM=", 1),
            ("ordinary audit text", 0),
            ("Proxy-Authorization: Bearer synthetic-marker", 0),
            ("Authorization: Basic malformed?value", 0),
            (padded.as_str(), 0),
            (
                "DATABASE_URI=postgresql://fixture:synthetic%40value@db.example.invalid:5432/work",
                8,
            ),
            (
                r#"{"endpoint":"rediss://fixture:synthetic@[2001:db8::1]:6380/1"}"#,
                8,
            ),
            (
                "mongodb://fixture:synthetic@db1.example.invalid,db2.example.invalid/work",
                8,
            ),
            (
                "postgres://db.example.invalid/path/fixture:synthetic@host",
                0,
            ),
            ("postgres://fixture:${VALUE}@db.example.invalid", 0),
            ("postgres://fixture:synthetic%zz@db.example.invalid", 0),
        ];
        let guard = guard.restrict_to_memory().unwrap();
        for _ in 0..REPEATS {
            for (sample, expected) in patterns {
                assert_eq!(
                    u8::from(classify(&guard, black_box(sample.as_bytes())).credential_patterns),
                    expected
                );
            }
        }
        return;
    }
    if mode.as_deref() == Some("--sealed") {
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
    let measure = |mode| {
        let mut samples = [0u128; 7];
        for sample in &mut samples {
            let now = Instant::now();
            let status = Command::new(&exe).env_clear().arg(mode).status().unwrap();
            assert!(status.success());
            *sample = now.elapsed().as_micros();
        }
        samples.sort_unstable();
        samples[3]
    };
    println!(
        "additional_cases={} tp={} fp={} tn={} fn={}",
        extended.len(),
        EXTENDED[0],
        EXTENDED[1],
        EXTENDED[2],
        EXTENDED[3]
    );
    println!("synthetic_cases={} tp={} fp={} tn={} fn={} samples=7 hints_per_sample={} median_us_including_startup={}",
        corpus.len(),EXPECTED[0],EXPECTED[1],EXPECTED[2],EXPECTED[3],REPEATS*corpus.len(),measure("--sealed"));
    println!(
        "credential_pattern_cases={PATTERN_CASES} samples=7 hints_per_sample={} median_us_including_startup={}",
        REPEATS * PATTERN_CASES,
        measure("--sealed-patterns")
    );
    println!(
        "python_registry_cases={} tp={} fp=0 tn={} fn=0 samples=7 hints_per_sample={} median_us_including_startup={}",
        python.len(),
        python.iter().filter(|(_, format)| format.is_some()).count(),
        python.iter().filter(|(_, format)| format.is_none()).count(),
        PYTHON_REPEATS * python.len(),
        measure("--sealed-python-registry")
    );
    println!(
        "aws_profile_cases={} tp={} fp=0 tn={} fn=0 samples=7 hints_per_sample={} median_us_including_startup={}",
        aws.len(),
        aws.iter().filter(|(_, expected)| *expected).count(),
        aws.iter().filter(|(_, expected)| !*expected).count(),
        AWS_REPEATS * aws.len(),
        measure("--sealed-aws-profile")
    );
    println!(
        "gnupg_options_cases={} tp={} fp=0 tn={} fn=0 samples=7 hints_per_sample={} median_us_including_startup={}",
        gnupg.len(),
        gnupg.iter().filter(|(_, format)| format.is_some()).count(),
        gnupg.iter().filter(|(_, format)| format.is_none()).count(),
        GNUPG_REPEATS * gnupg.len(),
        measure("--sealed-gnupg")
    );
    println!(
        "cargo_registry_cases={} tp={} fp=0 tn={} fn=0 samples=7 hints_per_sample={} median_us_including_startup={}",
        cargo_registry.len(),
        cargo_registry.iter().filter(|(_, expected)| *expected).count(),
        cargo_registry.iter().filter(|(_, expected)| !*expected).count(),
        CARGO_REGISTRY_REPEATS * cargo_registry.len(),
        measure("--sealed-cargo-registry")
    );
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    panic!("requires validated Linux guard");
}
