use ds_domain::formats::{
    credential_coverage::{Status, UnassessedReason},
    Format, FormatEvidence, FormatSnapshot, MAX_FORMAT_INPUT_BYTES, MAX_SAMPLES, RULE_VERSION,
};
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

const AT: &str = "2026-03-01T00:00:00Z";
const FIELD: &str = "potential-credential-field";

struct Case {
    input: Vec<u8>,
    format: Format,
    status: Status,
}

fn run(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success() && result.stderr.is_empty(),
        "{:?}",
        result.status
    );
    for channel in [&result.stdout, &result.stderr] {
        assert!(!channel
            .windows(b"SYNTHETIC-CANARY".len())
            .any(|part| part == b"SYNTHETIC-CANARY"));
    }
    result
}

fn framed<'a>(inputs: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let inputs: Vec<_> = inputs.into_iter().collect();
    let sizes: Vec<_> = inputs.iter().map(|input| input.len()).collect();
    let mut bytes = serde_json::to_vec(&json!({"schema_version":1,"sizes":sizes})).unwrap();
    bytes.push(b'\n');
    for input in inputs {
        assert!(input.len() <= MAX_FORMAT_INPUT_BYTES);
        bytes.extend_from_slice(input);
    }
    bytes
}

fn utf16(text: &str, little_endian: bool) -> Vec<u8> {
    let (bom, encode): (_, fn(u16) -> [u8; 2]) = if little_endian {
        ([0xff, 0xfe], u16::to_le_bytes)
    } else {
        ([0xfe, 0xff], u16::to_be_bytes)
    };
    bom.into_iter()
        .chain(text.encode_utf16().flat_map(encode))
        .collect()
}

fn encoded_cases(corpus: &mut Vec<Case>, text: &str, format: Format, status: Status) {
    for input in [
        text.as_bytes().to_vec(),
        [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
        utf16(text, true),
        utf16(text, false),
    ] {
        corpus.push(Case {
            input,
            format,
            status,
        });
    }
}

#[test]
fn sealed_structured_corpus_keeps_json_array_evidence_and_parser_limits() {
    let malformed = Status::Unassessed {
        reason: UnassessedReason::Malformed,
    };
    let limited = Status::Unassessed {
        reason: UnassessedReason::DocumentLimit,
    };
    let opaque = Status::Unassessed {
        reason: UnassessedReason::Opaque,
    };
    let mut corpus = Vec::new();
    for whitespace in ["\n", "\r\n", "\n \t"] {
        let beginning = format!("[[]{whitespace},{{\"tok\\u0065n\":\"SYNTHETIC-CANARY\"}}");
        encoded_cases(
            &mut corpus,
            &format!("{beginning}]"),
            Format::JsonArray,
            Status::Observed,
        );
        encoded_cases(
            &mut corpus,
            &format!("[[1,2]{whitespace},{{\"label\":\"SYNTHETIC-CANARY\"}}]"),
            Format::JsonArray,
            Status::NoMatch,
        );
        encoded_cases(
            &mut corpus,
            &format!("[[]{whitespace},{{\"token\":\"SYNTHETIC-CANARY\",\"tok\\u0065n\":null}}]"),
            Format::Malformed,
            malformed,
        );
        encoded_cases(
            &mut corpus,
            &format!("{beginning}] extra"),
            Format::Malformed,
            malformed,
        );
        encoded_cases(
            &mut corpus,
            &format!("{beginning}{}]", ",0".repeat(254)),
            Format::JsonArray,
            Status::Observed,
        );
        encoded_cases(
            &mut corpus,
            &format!("{beginning}{}]", ",0".repeat(255)),
            Format::DocumentLimit,
            limited,
        );
    }
    for (text, format) in [
        ("[\"fixture\"]\ntoken = 'SYNTHETIC-CANARY'", Format::Toml),
        ("[[fixture]]\ntoken = 'SYNTHETIC-CANARY'", Format::Toml),
        ("[fixture]\nTOKEN: SYNTHETIC-CANARY", Format::Ini),
    ] {
        encoded_cases(&mut corpus, text, format, Status::Observed);
    }

    let payload = "[[]\n,{\"token\":\"SYNTHETIC-CANARY\"}]";
    for length in 1..payload.len() {
        corpus.push(Case {
            input: payload.as_bytes()[..length].to_vec(),
            format: Format::Malformed,
            status: malformed,
        });
    }
    for little_endian in [true, false] {
        let bytes = utf16(payload, little_endian);
        for length in (3..bytes.len()).step_by(2) {
            corpus.push(Case {
                input: bytes[..length].to_vec(),
                format: Format::Opaque,
                status: opaque,
            });
        }
    }
    let mut full = payload.as_bytes().to_vec();
    full.resize(MAX_FORMAT_INPUT_BYTES, b' ');
    corpus.push(Case {
        input: full,
        format: Format::JsonArray,
        status: Status::Observed,
    });

    let evidence = FormatEvidence::PotentialCredentialField;
    for (batch_index, batch) in corpus.chunks(MAX_SAMPLES).enumerate() {
        let bytes = framed(batch.iter().map(|case| case.input.as_slice()));
        let exported = run(&["synthetic-formats", AT, "snapshot"], &bytes);
        let snapshot = FormatSnapshot::decode(&exported.stdout).unwrap();
        let coverage = snapshot.credential_coverage(evidence).unwrap();
        assert_eq!(coverage.rule_version, RULE_VERSION);
        assert_eq!(coverage.samples.len(), batch.len());
        for (index, (case, inspected)) in batch.iter().zip(&coverage.samples).enumerate() {
            let report = snapshot.sample_evidence(index as u8).unwrap();
            assert_eq!(
                report.observations.first(),
                Some(&case.format.label()),
                "batch {batch_index}, sample {index}"
            );
            assert_eq!(
                inspected.status, case.status,
                "batch {batch_index}, sample {index}"
            );
        }
        let direct = run(
            &["synthetic-formats", AT, "credential-coverage", FIELD],
            &bytes,
        );
        let replay = run(
            &["from-format-snapshot", "credential-coverage", FIELD],
            &exported.stdout,
        );
        assert_eq!(direct.stdout, replay.stdout);
    }
    println!(
        "validated {} structured samples across the sealed worker and snapshot reader",
        corpus.len()
    );
}

#[test]
fn google_credential_shapes_are_versioned_and_redacted() {
    let rows = [
        (
            br#"{"type":"authorized_user","client_id":"SYNTHETIC-CANARY","client_secret":"","refresh_token":"${FIXTURE_TOKEN}","rapt_token":null}"#.as_slice(),
            Format::GoogleCredentialsJson,
            5,
        ),
        (
            br#"{"type":"service_account","client_email":"SYNTHETIC-CANARY@example.invalid","token_uri":"https://oauth.synthetic.invalid/token","private_key":"SYNTHETIC-CANARY\n"}"#.as_slice(),
            Format::GoogleCredentialsJson,
            4,
        ),
        (
            br#"{"type":"service_account","client_email":"SYNTHETIC-CANARY","private_key":"SYNTHETIC-CANARY"}"#.as_slice(),
            Format::JsonObject,
            4,
        ),
        (
            br#"{"type":"authorized_user","client_id":"SYNTHETIC-CANARY","client_secret":false,"refresh_token":"SYNTHETIC-CANARY"}"#.as_slice(),
            Format::JsonObject,
            12,
        ),
        (
            br#"{"type":"external_account","token":"SYNTHETIC-CANARY"}"#.as_slice(),
            Format::JsonObject,
            4,
        ),
        (
            br#"{"type":"authorized_user","\u0074ype":"service_account"}"#.as_slice(),
            Format::Malformed,
            0,
        ),
    ];
    let mut batch = Vec::new();
    let mut kinds = Vec::new();
    for (input, format, mask) in rows {
        for bytes in [
            input.to_vec(),
            utf16(std::str::from_utf8(input).unwrap(), true),
        ] {
            batch.push(Case {
                input: bytes,
                format,
                status: if format == Format::Malformed {
                    Status::Unassessed {
                        reason: UnassessedReason::Malformed,
                    }
                } else {
                    Status::Observed
                },
            });
            kinds.push(mask);
        }
    }

    let exported = run(
        &["synthetic-formats", AT, "snapshot"],
        &framed(batch.iter().map(|case| case.input.as_slice())),
    );
    let text = std::str::from_utf8(&exported.stdout).unwrap();
    for omitted in ["FIXTURE_TOKEN", "oauth.synthetic.invalid", "client_email"] {
        assert!(!text.contains(omitted));
    }
    let snapshot = FormatSnapshot::decode(&exported.stdout).unwrap();
    let coverage = snapshot
        .credential_coverage(FormatEvidence::PotentialCredentialField)
        .unwrap();
    for (index, case) in batch.iter().enumerate() {
        let report = snapshot.sample_evidence(index as u8).unwrap();
        assert_eq!(report.observations.first(), Some(&case.format.label()));
        assert_eq!(coverage.samples[index].status, case.status);
    }
    let mut wire: Value = serde_json::from_slice(&exported.stdout).unwrap();
    assert_eq!(wire["credential_value_kinds"], json!(kinds));
    wire["rule_version"] = json!(41);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
    wire["rule_version"] = json!(RULE_VERSION);
    wire["credential_value_kinds"][0] = json!(2);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
}

#[test]
fn http_credential_lists_are_found_by_content_without_exporting_credentials() {
    const POPULATED: &str =
        "https://SYNTHETIC-CANARY:SYNTHETIC-CANARY%3A'$@synthetic-origin.invalid/scoped%20path";
    const EMPTY: &str = "HTTP://SYNTHETIC-CANARY:@[2001:db8::1]:8080/workspace";
    let positive: [(String, &[&str]); 4] = [
        (POPULATED.to_owned(), &["credential-value-literal"]),
        (EMPTY.to_owned(), &["credential-value-empty"]),
        (
            format!("{POPULATED}\r\n{EMPTY}\r\n"),
            &["credential-value-empty", "credential-value-literal"],
        ),
        (
            format!("{POPULATED}\n").repeat(64),
            &["credential-value-literal"],
        ),
    ];
    let negative = [
        format!("{POPULATED}\n").repeat(65),
        format!("{POPULATED}\n\n"),
        format!("# note\n{POPULATED}"),
        format!("{POPULATED}\nnot-a-credential"),
        format!("prefix {POPULATED}"),
        format!("{POPULATED}?query"),
        format!("{POPULATED}#fragment"),
        format!("{POPULATED} trailing"),
        format!("\u{feff}{POPULATED}"),
        format!(
            "https://SYNTHETIC-CANARY:{}@synthetic-origin.invalid",
            "x".repeat(1024)
        ),
        "https://x:p%G0@synthetic-origin.invalid".into(),
        "https://x:p%0d@synthetic-origin.invalid".into(),
        "https://x:p@synthetic-origin.invalid/path%7F".into(),
        "https://x:p@synthetic-origin.invalid/path%".into(),
        "https://x@synthetic-origin.invalid".into(),
        "https://:p@synthetic-origin.invalid".into(),
        "https://x:p@bad_host.invalid".into(),
        "https://x:p@synthetic-origin.invalid:65536".into(),
        "https://x:p@z@synthetic-origin.invalid".into(),
        "ftp://x:p@synthetic-origin.invalid".into(),
    ];
    let input = framed(
        positive
            .iter()
            .map(|(input, _)| input.as_bytes())
            .chain(negative.iter().map(|input| input.as_bytes())),
    );
    let exported = run(&["synthetic-formats", AT, "snapshot"], &input);
    let output = std::str::from_utf8(&exported.stdout).unwrap();
    for omitted in [
        "synthetic-origin.invalid",
        "scoped%20path",
        "2001:db8",
        "workspace",
    ] {
        assert!(!output.contains(omitted));
    }
    let snapshot = FormatSnapshot::decode(&exported.stdout).unwrap();
    let format = Format::HttpCredentialUrlList.label();
    for (index, (_, kinds)) in positive.iter().enumerate() {
        let report = snapshot.sample_evidence(index as u8).unwrap();
        let expected = [format, FIELD].into_iter().chain(kinds.iter().copied());
        assert!(report
            .observations
            .iter()
            .copied()
            .take(2 + kinds.len())
            .eq(expected));
    }
    for (index, _) in negative.iter().enumerate() {
        let report = snapshot
            .sample_evidence((index + positive.len()) as u8)
            .unwrap();
        assert_ne!(
            report.observations.first(),
            Some(&format),
            "negative case {index}"
        );
    }

    let filter = [format, "credential-value-literal"];
    let direct = run(
        &[
            "synthetic-formats",
            AT,
            "find-evidence",
            filter[0],
            filter[1],
        ],
        &input,
    );
    let replay = run(
        &[
            "from-format-snapshot",
            "find-evidence",
            filter[0],
            filter[1],
        ],
        &exported.stdout,
    );
    assert_eq!(direct.stdout, replay.stdout);
    let query: Value = serde_json::from_slice(&replay.stdout).unwrap();
    let ids = query["result"]["page"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["sample.00", "sample.02", "sample.03"]);
}

#[test]
fn single_file_snapshot_preserves_sops_recipient_evidence() {
    use std::{fs, path::Path};

    let bytes = br#"
token: ENC[AES256_GCM,data:YQ==,iv:Yg==,tag:Yw==,type:str]
sops:
  version: 3.9.4
  mac: ENC[AES256_GCM,data:YQ==,iv:Yg==,tag:Yw==,type:str]
  age:
    - recipient: RECIPIENT-CANARY
      enc: WRAPPED-KEY-CANARY
"#;
    let fixture = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("synthetic-sops-single-{}", std::process::id()));
    fs::File::create_new(&fixture)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    let single = run(
        &[
            "synthetic-format-file",
            fixture.to_str().unwrap(),
            "--snapshot",
            AT,
        ],
        b"",
    );
    fs::remove_file(fixture).unwrap();
    let batch = run(
        &["synthetic-formats", AT, "snapshot"],
        &framed([bytes.as_slice()]),
    );
    let single = FormatSnapshot::decode(&single.stdout).unwrap();
    assert_eq!(single, FormatSnapshot::decode(&batch.stdout).unwrap());
    assert_eq!(
        single.sample_evidence(0).unwrap().observations,
        ["sops-document", "sops-age-recipient"]
    );
    let serialized = serde_json::to_string(&single).unwrap();
    assert!(!serialized.contains("CANARY"));
}

#[test]
fn sealed_vault_scalars_preserve_only_cleartext_evidence() {
    let vault = format!(
        "password: !vault |\n  $ANSIBLE_VAULT;1.2;AES256;https://user:SYNTHETIC-CANARY@example.invalid\n  {}\n",
        "a".repeat(80),
    );
    let mixed = format!(
        "---\n{vault}api_token: SYNTHETIC-CANARY\nheaders:\n  authorization: 'Bearer SYNTHETIC-CANARY'\n"
    );
    let generic = b"comment: 'the !vault tag is supported here'\n";
    let requests = [
        vault.clone(),
        mixed,
        String::from_utf8(generic.to_vec()).unwrap(),
        vault.replace("!vault |", "!other |"),
        vault.replace("!vault |", "!vault >"),
        vault.replace("!vault |", "&alias !vault |"),
        vault.replace(&"a".repeat(80), &"a".repeat(79)),
        format!("{vault}password: SYNTHETIC-CANARY\n"),
        format!("{vault}---\nother: SYNTHETIC-CANARY\n"),
        format!("%TAG ! tag:example.invalid,2026:\n---\n{vault}"),
        format!("{vault}alias: *other\n"),
        format!("{vault}<<: {{ordinary: true}}\n"),
        vault.strip_prefix("password: ").unwrap().to_owned(),
    ];
    let input = framed(requests.iter().map(|sample| sample.as_bytes()));
    let report = run(&["synthetic-formats", AT, "snapshot"], &input);
    let snapshot = FormatSnapshot::decode(&report.stdout).unwrap();
    let sealed = snapshot.sample_evidence(0).unwrap();
    let mixed = snapshot.sample_evidence(1).unwrap();
    assert_eq!(sealed.rule_version, ds_domain::formats::RULE_VERSION);
    assert_eq!(sealed.observations, ["ansible-vault-yaml"]);
    assert_eq!(
        mixed.observations,
        [
            "ansible-vault-yaml",
            FIELD,
            "credential-value-literal",
            "credential-pattern-http-bearer",
        ]
    );
    let field = FormatEvidence::PotentialCredentialField;
    let encrypted = Status::Unassessed {
        reason: UnassessedReason::EncryptedContent,
    };
    assert_eq!(sealed.credential_status(field), Some(encrypted));
    assert_eq!(mixed.credential_status(field), Some(Status::Observed));
    let uri = FormatEvidence::from_label("credential-pattern-uri-user-password").unwrap();
    assert_eq!(mixed.credential_status(uri), Some(encrypted));
    assert_eq!(snapshot.sample_evidence(2).unwrap().observations, ["yaml"]);
    for index in 3..requests.len() {
        let evidence = snapshot.sample_evidence(index.try_into().unwrap()).unwrap();
        assert_ne!(evidence.observations[0], "ansible-vault-yaml", "{index}");
    }

    let mut archived: Value = serde_json::from_slice(&report.stdout).unwrap();
    archived["rule_version"] = json!(71);
    let older_claim = serde_json::to_vec(&archived).unwrap();
    assert!(FormatSnapshot::decode(&older_claim).is_none());
    assert!(FormatSnapshot::decode_stored(&older_claim).is_none());
}

#[test]
fn archived_rule_23_array_replays_its_recorded_assessment() {
    let prior = serde_json::to_vec(&json!({
        "schema_version": 1,
        "rule_version": 23,
        "observed_at": AT,
        "samples": [["malformed",false]],
        "credential_value_kinds": [0]
    }))
    .unwrap();
    let reopened = run(
        &["from-format-snapshot", "credential-coverage", FIELD],
        &prior,
    );
    let value: Value = serde_json::from_slice(&reopened.stdout).unwrap();
    assert_eq!(value["result"]["rule_version"], 23);
    assert_eq!(
        value["result"]["samples"],
        json!([{"id":"sample.00","status":"unassessed","reason":"malformed"}])
    );
}
