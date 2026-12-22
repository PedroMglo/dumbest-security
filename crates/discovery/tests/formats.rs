//! Dedicated computation worker. No test harness threads or I/O after sealing.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "formats/recorded_reuse.rs"]
mod recorded_reuse;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "formats/selection_pressure.rs"]
mod selection_pressure;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--selection-pressure") => {
            selection_pressure::worker(std::env::args_os().nth(2).unwrap().into());
            return;
        }
        Some("--kubernetes-pressure") => return selection_pressure::kubernetes_worker(true),
        Some("--kubernetes-control") => return selection_pressure::kubernetes_worker(false),
        Some("--check-public-input") => return selection_pressure::check_public_input(),
        Some("--public-input") => return selection_pressure::public_input_worker(),
        Some("--check-keepass-input") => return selection_pressure::check_keepass_input(),
        Some("--keepass-input") => return selection_pressure::keepass_input_worker(),
        Some("--recorded-public-input") => return selection_pressure::recorded_public_worker(),
        Some("--check-recorded-reuse") => return recorded_reuse::check(),
        Some("--recorded-reuse-child") => return recorded_reuse::worker(),
        _ => {}
    }
    selection_pressure::check();
    selection_pressure::check_kubernetes();
    for mode in [
        "--check-public-input",
        "--check-keepass-input",
        "--check-recorded-reuse",
    ] {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .arg(mode)
            .status()
            .unwrap()
            .success());
    }
    use ds_discovery::formats::{classify, Format::*, MAX_INPUT};
    use ds_domain::formats::CredentialValueKind::*;
    let cases: &[(&[u8], _, bool)] = &[
        (br#"{"token":"SYNTHETIC-CANARY"}"#, JsonObject, true),
        (
            br#"{"user":"token","metadata":{"id":1}}"#,
            JsonObject,
            false,
        ),
        (br#"{"pass\u0077ord":null}"#, JsonObject, true),
        (
            br#"[{"nested":[{"token":"SYNTHETIC-CANARY"}]}]"#,
            JsonArray,
            true,
        ),
        (br#"{"a":[1,2.0,-2,true,null,"secret"]}"#, JsonObject, false),
        (br#"{"a":{"secret":true},"a":2}"#, Malformed, false),
        (br#"{"secret":"x","\u0073ecret":2}"#, Malformed, false),
        (br#"[{"secret":"x"},]"#, Malformed, false),
        (br#"{"token":}"#, Malformed, false),
        (br#"{"token":1} trailing"#, Malformed, false),
        (b"export API_KEY=SYNTHETIC-CANARY", AssignmentText, true),
        (b"# token=synthetic\nname=demo", AssignmentText, false),
        (b"-----BEGIN CERTIFICATE-----\n", CertificateArmor, false),
        (
            b"-----BEGIN OPENSSH PRIVATE KEY-----",
            PrivateKeyArmor,
            false,
        ),
        (b"-----BEGIN PGP MESSAGE-----", OpenPgpArmor, false),
        (b"-----BEGIN PGP SIGNATURE-----", OpenPgpArmor, false),
        (b"-----BEGIN PGP SIGNED MESSAGE-----", OpenPgpArmor, false),
        (
            b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nSYNTHETIC-CANARY",
            OpenPgpSecretKeyArmor,
            false,
        ),
        (b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", KdbxHeader, false),
        (b"SQLite format 3\0", SqliteHeader, false),
        (b"PK\x03\x04", ZipHeader, false),
        (b"\x1f\x8b\x08", GzipHeader, false),
        (b"\xff", Opaque, false),
        (b"\0token=synthetic", Opaque, false),
        (b"unknown", OtherText, false),
        (
            include_bytes!("../../../fixtures/apache-auth-v1"),
            ApacheAuthConfig,
            true,
        ),
        (b"service:\n  - token: SYNTHETIC-CANARY", Yaml, true),
        (b"---\nitems: [secret, token, password]\n", Yaml, false),
        (b"token: disabled\ntoken: synthetic", Malformed, false),
        (b"a: &ref {secret: synthetic}\nb: *ref", Malformed, false),
        (b"token: !custom synthetic", Malformed, false),
        (b"token: synthetic\n---\nname: test", Malformed, false),
        (b"token: x\n<<: {name: test}", Malformed, false),
        (b"token: x\nbroken: [", Malformed, false),
        (
            b"[[clients]]\naccess_token = 'SYNTHETIC-CANARY'",
            Toml,
            true,
        ),
        (b"service.nested = {password = 'placeholder'}", Toml, true),
        (b"[service]\nnote='token'\n", Toml, false),
        (b"[service]\ntoken=1\ntoken=2", Malformed, false),
        (b"; settings\n[service]\nTOKEN: SYNTHETIC-CANARY", Ini, true),
        (b"[service]\nendpoint=https://example.invalid\n", Ini, false),
        (
            b"[service]\nToken: synthetic\ntoken: synthetic",
            Malformed,
            false,
        ),
        (
            b"[service]\ntoken: synthetic\n[Service]\nname: test",
            Malformed,
            false,
        ),
        (b"[service]\ntoken=[broken", Malformed, false),
        (b"export TOKEN='synthetic'", AssignmentText, true),
        (b"api_key: synthetic", Yaml, true),
        (&[b'a'; MAX_INPUT + 1], Limit, false),
    ];
    let deep = format!("{}0{}", "[".repeat(17), "]".repeat(17));
    let wide = format!("[{}0]", "0,".repeat(256));
    let map = format!(
        "{{{}}}",
        (0..129)
            .map(|i| format!(r#""a{i}":0"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let long_json_key = format!(r#"{{"{}":1}}"#, "k".repeat(257));
    let deep_yaml = format!("example: {}0{}", "[".repeat(18), "]".repeat(18));
    let wide_yaml = format!("array: [{}0]", "0,".repeat(256));
    let deep_toml = format!("{}token = true", "key.".repeat(17));
    let wide_toml = format!("items = [{}0]", "0,".repeat(256));
    let toml_preflight_limit = format!("{}token = true", "key.".repeat(65));
    let ini_body = (0..128)
        .map(|index| format!("name{index}: synthetic\n"))
        .collect::<String>();
    let wide_ini = format!("[fixture]\n{ini_body}token: SYNTHETIC-CANARY");
    let long_ini_key = format!("[fixture]\n{}: synthetic", "k".repeat(129));
    let too_many_ini_sections = (0..33)
        .map(|index| format!("[section{index}]\ntoken: SYNTHETIC-CANARY\n"))
        .collect::<String>();
    let boundary_samples = [
        (format!("{}0{}", "[".repeat(16), "]".repeat(16)), JsonArray),
        (format!("[{}0]", "0,".repeat(255)), JsonArray),
        (format!(r#"{{"{}":1}}"#, "k".repeat(256)), JsonObject),
        (format!("array: [{}0]", "0,".repeat(255)), Yaml),
        (format!("items = [{}0]", "0,".repeat(255)), Toml),
        (format!("[fixture]\n{ini_body}"), Ini),
        (
            format!(
                "[fixture]\nendpoint: https://example.invalid/{}",
                ".".repeat(65)
            ),
            Ini,
        ),
    ];
    let sample = "{\"password\":\"SYNTHETIC-CANARY 🧪\"}";
    let little: Vec<_> = [0xff, 0xfe]
        .into_iter()
        .chain(sample.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let big: Vec<_> = [0xfe, 0xff]
        .into_iter()
        .chain(sample.encode_utf16().flat_map(u16::to_be_bytes))
        .collect();
    let mut keybox = [0; 32];
    keybox[..12].copy_from_slice(b"\0\0\0\x20\x01\x01\0\x02KBXf");
    let mut v4 = [0; 192];
    v4[0] = 4;
    v4[5] = 1;
    let mut public = [0; 42];
    public[0] = 6;
    public[5] = 27;
    public[9] = 32;
    let mut secret = public.to_vec();
    secret.extend_from_slice(b"\0SYNTHETIC-CANARY");
    let mut wrong_width = public;
    wrong_width[5] = 28;
    let mut invalid_count = public;
    invalid_count[6..10].fill(0xff);
    let mut unknown_algorithm = public;
    unknown_algorithm[5] = 255;
    let binary_cases = [
        (
            [b"\xc6\xc0\0".as_slice(), &v4].concat(),
            OpenPgpPublicKeyHeader,
        ),
        (
            [b"\x99\0\xc0".as_slice(), &v4].concat(),
            OpenPgpPublicKeyHeader,
        ),
        (
            [b"\x94\xc0".as_slice(), &v4].concat(),
            OpenPgpSecretKeyHeader,
        ),
        (
            [b"\x9a\0\0\0\xc0".as_slice(), &v4].concat(),
            OpenPgpPublicKeyHeader,
        ),
        (
            [b"\xc6\xff\0\0\0\x2a".as_slice(), &public].concat(),
            OpenPgpPublicKeyHeader,
        ),
        (
            [b"\xc5\x3b".as_slice(), &secret].concat(),
            OpenPgpSecretKeyHeader,
        ),
        ([b"\xc5\x2a".as_slice(), &public].concat(), Opaque),
        ([b"\xc6\x3b".as_slice(), &secret].concat(), Opaque),
        (
            [b"\xc6\xff\xff\xff\xff\xff".as_slice(), &public].concat(),
            Opaque,
        ),
        ([b"\xc6\xe5".as_slice(), &public].concat(), Opaque),
        ([b"\x9b".as_slice(), &public].concat(), Opaque),
        ([b"\xce\x2a".as_slice(), &public].concat(), Opaque),
        ([b"\xc6\x2a".as_slice(), &wrong_width].concat(), Opaque),
        ([b"\xc6\x2a".as_slice(), &invalid_count].concat(), Opaque),
        (
            [b"\xc6\x2a".as_slice(), &unknown_algorithm].concat(),
            Opaque,
        ),
        (keybox.to_vec(), GnuPgKeyboxHeader),
        (keybox[..12].to_vec(), Opaque),
        ([b"\0\0\0\x21".as_slice(), &keybox[4..]].concat(), Opaque),
        ([&keybox[..5], b"\x02", &keybox[6..]].concat(), Opaque),
    ];
    let pgpass_at_limit = "db.invalid:5432:demo:demo:SYNTHETIC-CANARY\n".repeat(64);
    let pgpass_past_limit =
        format!("{pgpass_at_limit}db.invalid:5432:demo:demo:SYNTHETIC-CANARY\n");
    let netrc_at_limit = "machine db.invalid login demo password SYNTHETIC-CANARY\n".repeat(64);
    let netrc_past_limit = format!("{netrc_at_limit}machine db.invalid login demo\n");
    let ssh = include_str!("../../../fixtures/ssh-public-v1.txt");
    let key = ssh.lines().nth(1).unwrap();
    let authorized = format!(
        "# SYNTHETIC-CANARY \r\n\tNo-X11-forwarding,command=\"SYNTHETIC-CANARY \\\"quoted\\\"\",from=\"one.invalid,two.invalid\"\t{key}\r\n{key}\n"
    );
    let ssh_at_limit = format!("{key}\n").repeat(64);
    let ssh_past_limit = format!("{ssh_at_limit}{key}\n");
    assert!(ssh_past_limit.len() <= MAX_INPUT);
    let guard = ds_isolation::OfflineGuard::enter()
        .unwrap()
        .restrict_to_memory()
        .unwrap();
    aws_profiles(&guard);
    gnupg_options(&guard);
    sops_documents(&guard);
    openssh_private_envelopes(&guard);
    for data in [
        "[Interface]\nPrivateKey = CANARY\nPrivateKey = CANARY\n",
        "[Interface]\nPresharedKey = CANARY\n",
        "[Interface]\n[Peer]\nPresharedKey = CANARY\n",
        "[Peer]\nPublicKey = CANARY\nPresharedKey = CANARY\n",
        "[Interface]\n[Peer]\nPublicKey = CANARY\nPrivateKey = CANARY\n",
    ] {
        assert_ne!(classify(&guard, data.as_bytes()).format, WireguardConfig);
    }
    let template = classify(
        &guard,
        b"[Interface]\nPrivateKey =\nPostUp = echo PRIVATE_CANARY\n[Peer]\nPublicKey = PUBLIC_CANARY\nPresharedKey = ${PSK_CANARY}\n",
    );
    assert_eq!(template.format, WireguardConfig);
    assert!(template.credential_patterns.is_empty());
    assert!(template
        .credential_value_kinds
        .iter()
        .eq([Empty, Reference]));
    for data in [
        deep,
        wide,
        map,
        long_json_key,
        deep_yaml,
        wide_yaml,
        deep_toml,
        wide_toml,
        toml_preflight_limit,
        wide_ini,
        long_ini_key,
        too_many_ini_sections,
    ] {
        let hint = classify(&guard, data.as_bytes());
        assert_eq!(hint.format, DocumentLimit);
        assert!(hint.credential_value_kinds.is_empty());
        assert!(!hint.potential_credential_field);
    }
    for (data, expected) in boundary_samples {
        assert_eq!(classify(&guard, data.as_bytes()).format, expected);
    }
    for &(input, format, potential_credential_field) in cases {
        let hint = classify(&guard, input);
        assert_eq!(hint.format, format);
        assert_eq!(hint.potential_credential_field, potential_credential_field);
        assert_eq!(
            !hint.credential_value_kinds.is_empty(),
            potential_credential_field
        );
        assert!(!format!("{hint:?}").contains("CANARY"));
    }
    let value_cases: &[(&[u8], _, &[_])] = &[
        (br#"{"password":null,"token":"${SYNTHETIC_CANARY}","access_token":"SYNTHETIC-CANARY","secret":{"api_key":true}}"#, JsonObject, &[Empty, Reference, Literal, Unclassified]),
        (br#"[{"token":" "},{"secret":""}]"#, JsonArray, &[Empty]),
        (br#"{"token":"${SYNTHETIC_CANARY:-fallback}","secret":"{{some_template}}"}"#, JsonObject, &[Unclassified]),
        (br#"{"token":["${SYNTHETIC_CANARY}","literal"],"label":"SYNTHETIC-CANARY"}"#, JsonObject, &[Unclassified]),
        (br#"{"token":"value","token":null}"#, Malformed, &[]),
        (b"password: Null\ntoken: ${SYNTHETIC_CANARY}\napi_key: 'null'\nsecret: 0x40", Yaml, &[Empty, Reference, Literal, Unclassified]),
        (b"password: |-\n  SYNTHETIC-CANARY\n", Yaml, &[Literal]),
        (b"password: SYNTHETIC-CANARY\nsecret: *unknown", Malformed, &[]),
        (b"password = ''\ntoken = '${SYNTHETIC_CANARY}'\napi_key = 'SYNTHETIC-CANARY'\nsecret = 42", Toml, &[Empty, Reference, Literal, Unclassified]),
        (b"[auth]\npassword:\ntoken: ${SYNTHETIC_CANARY}\napi_key: demo\nsecret: value with spaces\n", Ini, &[Empty, Reference, Literal, Unclassified]),
        (b"[auth]\npassword: marker\nPASSWORD: duplicate", Malformed, &[]),
        (b"export PASSWORD=\nTOKEN=${SYNTHETIC_CANARY}\nAPI_KEY='SYNTHETIC-CANARY'\nSECRET=value # ambiguous", AssignmentText, &[Empty, Reference, Literal, Unclassified]),
        (b"TOKEN=example in documentation", AssignmentText, &[Unclassified]),
        (b"export TOKEN='unfinished", AssignmentText, &[Unclassified]),
        (b"DATABASE_PASSWORD=\nAWS_SECRET_ACCESS_KEY='SYNTHETIC-CANARY'\nAPP_REFRESH_TOKEN=${SYNTHETIC_CANARY}\n", AssignmentText, &[Empty, Reference, Literal]),
        (b"API_KEY_FILE=/fixture\nREFRESH_TOKEN_EXPIRY=example\nAWS_ACCESS_KEY_ID=example\nUNKEYED_NOTSECRET=example\n", AssignmentText, &[]),
        (b"[auth]\napp-client-secret: SYNTHETIC-CANARY\nauth.api-key: ${SYNTHETIC_CANARY}\n", Ini, &[Reference, Literal]),
        (br#"{"GitHubToken":"plain","clientSecret":"SYNTHETIC-CANARY","service.private-key":null,"password-policy":"example","one::secret":"marker"}"#, JsonObject, &[Empty, Literal]),
        (br#"{"kind":"Secret","data":{"SYNTHETIC-CANARY":"dGVzdA=="},"apiVersion":"v1","stringData":{"pin":"","other":"${SYNTHETIC_CANARY}"}}"#, JsonObject, &[Empty, Reference, Literal]),
        (b"---\nstringData:\n  arbitrary-name: SYNTHETIC-CANARY\n  empty: ''\n  number: 7\napiVersion: v1\nkind: Secret\n", Yaml, &[Empty, Literal]),
        (br#"{"kind":"Secret","data":{"marker":["SYNTHETIC-CANARY"],"other":{"value":"fixture"},"number":123},"apiVersion":"v1"}"#, JsonObject, &[]),
        (br#"{"kind":"Secret","stringData":{"not a key":"SYNTHETIC-CANARY"},"apiVersion":"v1"}"#, JsonObject, &[]),
        (br#"{"kind":["Secret"],"data":{"marker":"SYNTHETIC-CANARY"},"apiVersion":"v1"}"#, JsonObject, &[]),
        (br#"[{"kind":"Secret","data":{"marker":"SYNTHETIC-CANARY"},"apiVersion":"v1"}]"#, JsonArray, &[]),
        (br#"{"kind":"Secret","data":{"marker":"SYNTHETIC-CANARY"},"other":{"apiVersion":"v1"}}"#, JsonObject, &[]),
        (b"kind: Secret\napiVersion: example.invalid/v1\ndata:\n  arbitrary: SYNTHETIC-CANARY\n", Yaml, &[]),
        (b"apiVersion: v1\nkind: ConfigMap\ndata: { arbitrary: SYNTHETIC-CANARY }\n", Yaml, &[]),
        (b"apiVersion: v1\nkind: Secret\nstringData: { alias: &a SYNTHETIC-CANARY }\n", Malformed, &[]),
        (br#"{"kind":"Secret","kind":"ConfigMap","apiVersion":"v1","data":{"marker":"SYNTHETIC-CANARY"}}"#, Malformed, &[]),
        (b"apiVersion = 'v1'\nkind = 'Secret'\n[data]\narbitrary = 'SYNTHETIC-CANARY'\n", Toml, &[]),
    ];
    for &(input, format, kinds) in value_cases {
        let hint = classify(&guard, input);
        assert_eq!(hint.format, format);
        assert!(hint.credential_value_kinds.iter().eq(kinds.iter().copied()));
        assert!(!format!("{hint:?}").contains("CANARY"));
    }
    for (input, kinds) in [
        (
            "# comment\r\n@synthetic:registry=https://packages.invalid\r\nnode-options[] = --test\r\nnode-options[] = --another\r\n//packages.invalid:4873/root%20package:_authToken=SYNTHETIC-CANARY # inline comment",
            &[Literal][..],
        ),
        (
            "; synthetic settings\n//[2001:db8::1]:8443/:_authToken=\"${SYNTHETIC_TOKEN?}\"\n//packages.invalid/:_password=\n//packages.invalid/:keyfile=/synthetic CANARY/file",
            &[Empty, Reference][..],
        ),
        (
            "//packages.invalid/:_auth=synthetic-auth\n//packages.invalid/:_authToken=${TOKEN}-suffix\n//packages.invalid/:_password=synthetic\\;suffix",
            &[Literal, Unclassified][..],
        ),
        ("//packages.invalid:_authToken=null", &[Unclassified][..]),
        (
            "//packages.invalid/:certfile=/synthetic-CANARY.pem\n//packages.invalid/:username=synthetic-CANARY",
            &[][..],
        ),
    ] {
        let hint = classify(&guard, input.as_bytes());
        assert_eq!(hint.format, NpmRegistryAuth, "{input}");
        assert!(hint.credential_value_kinds.iter().eq(kinds.iter().copied()));
    }
    for input in [
        "# //packages.invalid/:_authToken=CANARY",
        "message=//packages.invalid/:_authToken=CANARY",
        "//name@packages.invalid/:_authToken=CANARY",
        "//packages.invalid:0/:_authToken=CANARY",
        "//packages.invalid/invalid%2G/:_authToken=CANARY",
        "//packages.invalid/:_authToken[] = CANARY",
        "//packages.invalid/:_authToken=CANARY\n//packages.invalid/:_authToken=duplicate",
        "//packages.invalid/:_authToken=CANARY\nnon-configuration text",
    ] {
        assert_ne!(
            classify(&guard, input.as_bytes()).format,
            NpmRegistryAuth,
            "{input}"
        );
    }
    let kubeconfig_cases: &[(&str, _, &[_])] = &[
        (
            "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: null\nusers:\n- name: CANARY-user\n  user:\n    password: null\n    token: CANARY-token\n    client-key: /CANARY.key\n    exec: {command: CANARY-command}\n",
            Kubeconfig,
            &[Empty, Reference, Literal],
        ),
        (
            r#"{"users":[{"user":{"auth-provider":{"config":{"token":"CANARY-value"},"name":"CANARY-provider"}},"name":"CANARY-user"}],"kind":"Config","apiVersion":"v1"}"#,
            Kubeconfig,
            &[Reference],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY-user","user":{"client-key-data":"${CANARY}"}}]}"#,
            Kubeconfig,
            &[Literal],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY-user","user":{"tokenFile":"CANARY-path","exec":{"args":[{"command":"CANARY-nested"}]}}}]}"#,
            Kubeconfig,
            &[Reference, Unclassified],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY-user","user":{"client-key":[],"exec":null,"token":{"value":"CANARY"},"password":" "}}]}"#,
            Kubeconfig,
            &[Empty, Unclassified],
        ),
        (
            r#"{"kind":"Config","apiVersion":"v1","clusters":[{"name":"CANARY-cluster","cluster":{"server":"https://kube.invalid","certificate-authority-data":"CANARY-ca","password":"ignored-canary"}}],"users":[{"name":"CANARY-user","user":{"client-certificate":"CANARY-path","client-certificate-data":"CANARY-cert"}}]}"#,
            Kubeconfig,
            &[],
        ),
        (
            "contexts:\n- name: CANARY-context\n  context: {}\nkind: Config\napiVersion: v1\n",
            Kubeconfig,
            &[],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY"},{"user":{"token":"CANARY"}}]}"#,
            JsonObject,
            &[Literal],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","clusters":[{"name":"CANARY","cluster":{}}],"users":{}}"#,
            JsonObject,
            &[],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","contexts":[],"clusters":null,"users":[]}"#,
            JsonObject,
            &[],
        ),
        (
            r#"{"apiVersion":"v2","kind":"Config","users":[{"name":"CANARY","user":{"token":"CANARY"}}]}"#,
            JsonObject,
            &[Literal],
        ),
        (
            "apiVersion: v1\nkind: ConfigMap\nusers:\n- name: CANARY\n  user: {token: CANARY}\n",
            Yaml,
            &[Literal],
        ),
        (
            r#"{"outer":{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY","user":{"token":"CANARY"}}]}}"#,
            JsonObject,
            &[Literal],
        ),
        (
            r#"[{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY","user":{"token":"CANARY"}}]}]"#,
            JsonArray,
            &[Literal],
        ),
        (
            r#"{"services":{"worker":{"image":"example.invalid/fixture"}},"users":[{"name":"CANARY","user":{"token":"CANARY"}}]}"#,
            ComposeManifest,
            &[Literal],
        ),
        (
            r#"{"apiVersion":"v1","kind":"Config","users":[{"name":"CANARY","user":{"token":"CANARY","token":null}}]}"#,
            Malformed,
            &[],
        ),
        (
            "apiVersion: v1\nkind: Config\nusers:\n- name: CANARY\n  user: &a {token: CANARY}\n",
            Malformed,
            &[],
        ),
        (
            "apiVersion: v1\nkind: Config\nusers:\n- name: CANARY\n  user: {}\n---\nother: {}\n",
            Malformed,
            &[],
        ),
    ];
    for &(input, format, kinds) in kubeconfig_cases {
        let hint = classify(&guard, input.as_bytes());
        assert_eq!(hint.format, format, "{input}");
        assert!(
            hint.credential_value_kinds.iter().eq(kinds.iter().copied()),
            "{hint:?}"
        );
        assert_eq!(hint.potential_credential_field, !kinds.is_empty());
        let output = serde_json::to_string(&hint).unwrap();
        assert!(!output.contains("CANARY") && !output.contains(".invalid"));
    }
    let password_file_cases: &[(&[u8], _, &[_])] = &[
        (b"# synthetic sample\r\ndb.invalid:5432:demo:demo:SYNTHETIC-CANARY\\:marker\\\\end\r\n*:*:*:*:\r\n", Pgpass, &[Empty, Literal]),
        (b"2001\\:db8\\:\\:1:5432:synthetic\\:db:demo:${SYNTHETIC_CANARY}", Pgpass, &[Literal]),
        (b"/tmp/synthetic-socket:5432:demo:demo:  ", Pgpass, &[Literal]),
        (b"db.invalid:*:*:*:", Pgpass, &[Empty]),
        (b"# sample\r\nmachine \"db.invalid\" login SYNTHETIC-CANARY\r\n password \"quoted \\\"marker\\\"\\t\\\\end\" # comment\r\ndefault login demo password \"\"\r\n", Netrc, &[Empty, Literal]),
        (b"machine 2001:db8::1 login SYNTHETIC-CANARY\nmacdef fixture\npassword not-a-field\nmachine ignore.invalid\n\ndefault login demo", Netrc, &[]),
        (b"machine sample.invalid account ${SYNTHETIC_CANARY}", Netrc, &[Literal]),
        (b"machine sample.invalid password password", Netrc, &[Literal]),
        (b"default password \" \"", Netrc, &[Literal]),
        (pgpass_at_limit.as_bytes(), Pgpass, &[Literal]),
        (netrc_at_limit.as_bytes(), Netrc, &[Literal]),
    ];
    for &(input, format, kinds) in password_file_cases {
        let hint = classify(&guard, input);
        assert_eq!(hint.format, format);
        assert!(hint.credential_value_kinds.iter().eq(kinds.iter().copied()));
        let output = serde_json::to_string(&hint).unwrap();
        assert!(!output.contains("CANARY") && !output.contains(".invalid"));
    }
    let invalid_password_files: &[(&[u8], _)] = &[
        (b"db.invalid:0:demo:demo:canary", Pgpass),
        (b"db.invalid:65536:demo:demo:canary", Pgpass),
        (b"db.invalid:postgresql:demo:demo:canary", Pgpass),
        (b"db.invalid:5432::demo:canary", Pgpass),
        (b"db.invalid:5432:demo:demo:unescaped:colon", Pgpass),
        (b"db.invalid:5432:demo:demo:unknown\\z", Pgpass),
        (b"db.invalid:5432:demo:demo:canary\\", Pgpass),
        (b"db.invalid:5432:demo:demo:canary\nmalformed row", Pgpass),
        (pgpass_past_limit.as_bytes(), Pgpass),
        (b"machine sample.invalid", Netrc),
        (b"machine sample.invalid password", Netrc),
        (b"machine sample.invalid password \"unclosed", Netrc),
        (b"machine sample.invalid password \"invalid\\q\"", Netrc),
        (b"machine sample.invalid password \"x\"login demo", Netrc),
        (b"machine sample.invalid password a password b", Netrc),
        (
            b"default login demo machine sample.invalid password a",
            Netrc,
        ),
        (b"default login demo default password a", Netrc),
        (
            b"machine sample.invalid login demo\nmacdef fixture\npassword bogus\n",
            Netrc,
        ),
        (
            b"machine sample.invalid login demo\nmacdef\npassword bogus\n\n",
            Netrc,
        ),
        (netrc_past_limit.as_bytes(), Netrc),
    ];
    for &(input, format) in invalid_password_files {
        assert_ne!(classify(&guard, input).format, format);
    }
    let verifiers = include_str!("../../../fixtures/htpasswd-verifiers-v1");
    let expected = classify(&guard, verifiers.as_bytes());
    assert_eq!(expected.format, Htpasswd);
    assert!(expected.potential_credential_field);
    assert!(expected.credential_value_kinds.iter().eq([Unclassified]));
    assert!(expected.credential_patterns.is_empty());
    for record in verifiers.lines().filter(|line| !line.starts_with('#')) {
        assert_eq!(classify(&guard, record.as_bytes()), expected);
    }
    let crlf = verifiers.replace('\n', "\r\n");
    assert_eq!(classify(&guard, crlf.as_bytes()), expected);
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(verifiers.encode_utf16().flat_map(u16::to_le_bytes));
    assert_ne!(classify(&guard, &utf16).format, Htpasswd);
    let sample_user = "synthetic-bcrypt-canary";
    let sample_digest = verifiers.lines().nth(1).unwrap().split_once(':').unwrap().1;
    for invalid in [
        format!("{sample_user}:{sample_digest}\n{sample_user}:{sample_digest}"),
        format!("{sample_user}:{sample_digest}\nincomplete"),
        format!("{sample_user}:{sample_digest}\nother:plaintext"),
        format!("{sample_user}:{sample_digest}:extra"),
        format!(" {sample_user}:{sample_digest}"),
        format!("{}:{sample_digest}", "x".repeat(256)),
        format!("{sample_user}:{}", sample_digest.replace("04$", "32$")),
        format!(
            "{sample_user}:{}B",
            &sample_digest[..sample_digest.len() - 1]
        ),
        format!(
            "{sample_user}:{}",
            &sample_digest[..sample_digest.len() - 1]
        ),
        "synthetic:{SHA}c2hvcnQ=".into(),
        "synthetic:$apr1$synthetic::$extra".into(),
        verifiers.replace("rounds=6000", "rounds=999"),
        verifiers.replace("rounds=6000", "rounds=1000000000"),
        verifiers.replace("rounds=6000", "rounds=+6000"),
    ] {
        assert_ne!(classify(&guard, invalid.as_bytes()).format, Htpasswd);
    }
    let max_verifiers: String = (0..64)
        .map(|index| format!("synthetic-{index}:{sample_digest}\n"))
        .collect();
    assert_eq!(classify(&guard, max_verifiers.as_bytes()), expected);
    let extra = max_verifiers + &format!("synthetic-extra:{sample_digest}\n");
    let limited = classify(&guard, extra.as_bytes());
    assert_eq!(limited.format, DocumentLimit);
    assert!(!limited.potential_credential_field);
    let apache = classify(&guard, b"authuserfile /synthetic/selected");
    assert_eq!(apache.format, ApacheAuthConfig);
    assert!(apache.credential_value_kinds.iter().eq([Reference]));
    for unsupported in [
        b"# AuthUserFile /synthetic/selected".as_slice(),
        b"AuthGroupFile /synthetic/selected",
        b"AuthUserFile",
        b"<Directory /synthetic>\nAuthUserFile /synthetic/selected",
        b"<Location />\nAuthUserFile /synthetic/selected\n</Directory>",
        b"AuthName ignored \\\nAuthUserFile /synthetic/selected",
        b"# continued comment \\\nAuthUserFile /synthetic/selected",
    ] {
        assert_ne!(classify(&guard, unsupported).format, ApacheAuthConfig);
    }
    let encoded = data_encoding::BASE64.encode(b"SYNTHETIC-ACCOUNT:SYNTHETIC-REGISTRY-CANARY");
    let config = format!(
        r#"{{"auths":{{"registry.invalid":{{"auth":"{encoded}"}}}},"credsStore":"CANARY-helper"}}"#
    );
    let empty_password = data_encoding::BASE64.encode(b"SYNTHETIC-ACCOUNT:");
    let empty = format!(r#"{{"auths":{{"registry.invalid":{{"auth":"{empty_password}"}}}}}}"#);
    let registry_cases: &[(&str, _, &[_])] = &[
        (&config, RegistryAuthJson, &[Reference, Literal]),
        (&empty, RegistryAuthJson, &[Empty]),
        (
            r#"{"auths":{"registry.invalid":{"auth":"unrecognized-canary"}}}"#,
            RegistryAuthJson,
            &[Unclassified],
        ),
        (
            r#"{"auths":{"registry.invalid":{"identitytoken":"SYNTHETIC-CANARY","registryToken":"${SYNTHETIC_NAME}"}}}"#,
            RegistryAuthJson,
            &[Reference, Literal],
        ),
        (
            r#"{"auths":{"registry.invalid":{}}}"#,
            RegistryAuthJson,
            &[],
        ),
        (
            r#"{"auths":{},"credsStore":"CANARY-helper"}"#,
            RegistryAuthJson,
            &[Reference],
        ),
        (
            r#"{"credHelpers":{"registry.invalid":"CANARY-helper"}}"#,
            RegistryAuthJson,
            &[Reference],
        ),
        (r#"{"auths":{},"credsStore":""}"#, JsonObject, &[]),
        (r#"{"auths":{"registry.invalid":[]}}"#, JsonObject, &[]),
        (
            r#"{"auths":{"registry.invalid":{"photo":"SYNTHETIC-CANARY"}}}"#,
            JsonObject,
            &[],
        ),
        (
            r#"{"auths":{"registry.invalid":{"auth":true}}}"#,
            JsonObject,
            &[],
        ),
        (
            r#"{"credHelpers":{"registry.invalid":"/synthetic-canary/helper"}}"#,
            JsonObject,
            &[],
        ),
        (
            r#"{"auths":{"registry.invalid":{},"registry.invalid":{}}}"#,
            Malformed,
            &[],
        ),
        (
            r#"{"unrelated":{"auths":{"registry.invalid":{"auth":"SYNTHETIC-CANARY"}}}}"#,
            JsonObject,
            &[],
        ),
        (
            r#"[{"auths":{"registry.invalid":{"auth":"SYNTHETIC-CANARY"}}}]"#,
            JsonArray,
            &[],
        ),
    ];
    for &(input, format, kinds) in registry_cases {
        let hint = classify(&guard, input.as_bytes());
        assert_eq!(hint.format, format);
        assert!(hint.credential_value_kinds.iter().eq(kinds.iter().copied()));
        let output = serde_json::to_string(&hint).unwrap();
        for forbidden in [
            "CANARY",
            "canary",
            "registry.invalid",
            &encoded,
            &empty_password,
        ] {
            assert!(!output.contains(forbidden));
        }
    }
    let legacy = format!(
        r#"{{"https://registry.invalid/v1/":{{"auth":"{encoded}","email":"contact-CANARY"}},"localhost:5000":{{"auth":"{empty_password}"}}}}"#
    );
    for (input, format, kinds) in [
        (legacy.as_str(), DockerCfgJson, &[Empty, Literal][..]),
        (
            r#"{"registry.invalid":{"\u0061uth":"invalid-canary"}}"#,
            DockerCfgJson,
            &[Unclassified][..],
        ),
        (
            r#"{"[2001:db8::1]:5000":{"auth":"","identitytoken":"${FIXTURE}"}}"#,
            DockerCfgJson,
            &[Empty, Reference][..],
        ),
        (
            r#"{"registry.invalid":{"email":"contact-CANARY"}}"#,
            JsonObject,
            &[][..],
        ),
        (
            r#"{"application":{"auth":"generic-canary"}}"#,
            JsonObject,
            &[][..],
        ),
        (
            r#"{"registry.invalid":{"auth":"invalid-canary","extra":true}}"#,
            JsonObject,
            &[][..],
        ),
        (r#"{"registry.invalid":{"auth":true}}"#, JsonObject, &[][..]),
        (
            r#"{"registry.invalid":{"auth":""},"config":{"auth":""}}"#,
            JsonObject,
            &[][..],
        ),
        (
            r#"{"registry.invalid:bad-port":{"auth":""}}"#,
            JsonObject,
            &[][..],
        ),
        (r#"{"[not-an-ip]:5000":{"auth":""}}"#, JsonObject, &[][..]),
        (
            r#"{"registry.invalid":{"auth":"","auth":""}}"#,
            Malformed,
            &[][..],
        ),
        (r#"[{"registry.invalid":{"auth":""}}]"#, JsonArray, &[][..]),
    ] {
        let hint = classify(&guard, input.as_bytes());
        assert_eq!(hint.format, format);
        assert!(hint.credential_value_kinds.iter().eq(kinds.iter().copied()));
        let output = serde_json::to_string(&hint).unwrap();
        for forbidden in [
            "ANARY",
            "anary",
            "registry.invalid",
            "localhost:5000",
            "FIXTURE",
            &encoded,
            &empty_password,
        ] {
            assert!(!output.contains(forbidden));
        }
    }
    let limited = format!(
        "{{\"auths\":{{\"registry.invalid\":{{\"auth\":\"{encoded}\"}}}},\"other\":{}0{}}}",
        "[".repeat(16),
        "]".repeat(16)
    );
    let hint = classify(&guard, limited.as_bytes());
    assert_eq!(hint.format, DocumentLimit);
    assert!(hint.credential_value_kinds.is_empty());
    let known_hosts = format!(
        "# SYNTHETIC-CANARY\nexample.invalid,second.invalid {key}\n@revoked\t[2001:db8::1]:2222 {key}"
    );
    let bracketed_host = format!("[example.invalid]:2222 {key}");
    for (input, format) in [
        (ssh, SshPublicKeys),
        (&authorized, SshAuthorizedKeys),
        (&ssh_at_limit, SshPublicKeys),
        (&known_hosts, SshKnownHosts),
        (&bracketed_host, SshKnownHosts),
    ] {
        let hint = classify(&guard, input.as_bytes());
        assert_eq!(hint.format, format);
        assert!(hint.credential_value_kinds.is_empty());
        let output = serde_json::to_string(&hint).unwrap();
        for forbidden in ["SYNTHETIC-CANARY", ".invalid", "AAAAC3Nza", "occurrence"] {
            assert!(!output.contains(forbidden));
        }
    }
    for input in [
        ssh_past_limit,
        format!("arbitrary {key}"),
        format!("command=unquoted {key}"),
        format!("command=\"unclosed {key}"),
        format!("restrict, {key}"),
        format!("restrict=\"unexpected\" {key}"),
        format!("command=\"x\"restrict {key}"),
        format!("{key}\nssh-ed25519 truncated"),
        format!("example preceding text\n{key}"),
        format!("example.invalid {key}\n{key}"),
        format!("[example.invalid]:65536 {key}"),
        format!("@unknown example.invalid {key}"),
        format!("|1|not-a-salt|not-a-hash {key}"),
        key.replacen("ssh-ed25519", "ssh-rsa", 1),
        key.replacen("AAAAC3Nza", "AAAAC3Nz!", 1),
        "# ssh-ed25519 example\n".into(),
    ] {
        assert!(!matches!(
            classify(&guard, input.as_bytes()).format,
            SshPublicKeys | SshAuthorizedKeys | SshKnownHosts
        ));
    }
    for (input, format) in binary_cases {
        let hint = classify(&guard, &input);
        assert_eq!(hint.format, format);
        assert!(!hint.potential_credential_field);
        if format != Opaque {
            for end in 0..input.len() {
                assert_ne!(classify(&guard, &input[..end]).format, format);
            }
        }
    }
    for data in [&little, &big] {
        assert_eq!(classify(&guard, data), classify(&guard, sample.as_bytes()));
        assert_eq!(classify(&guard, &data[2..]).format, Opaque);
        assert_eq!(classify(&guard, &data[..data.len() - 1]).format, Opaque);
    }
    assert_eq!(classify(&guard, b"\xfe\xff\xd8\x00").format, Opaque);
    credential_patterns(&guard);
    xml_configuration(&guard);
    xml_connection_strings(&guard);
    credential_uris(&guard);
    gradle_properties(&guard);
    java_properties(&guard);
    cargo_registry_credentials(&guard);
    assert!(std::fs::File::open(".").is_err());
    // Creation only, no endpoint.
    assert_eq!(
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn sops_documents(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::{
        comparison::ComparisonSnapshot,
        credential_coverage::{Status, UnassessedReason},
        sops_providers::Provider,
        CredentialPattern, FormatEvidence, FormatSnapshot,
    };

    const SEALED: &str = "ENC[AES256_GCM,data:Zml4dHVyZQ==,iv:ZHVtbXk=,tag:ZHVtbXk=,type:str]";
    let yaml = format!(
        "items:\n  - token: {SEALED}\nsops:\n  version: 3.9.4\n  mac: {SEALED}\n  password: SYNTHETIC-CANARY\n  note: https://demo:SYNTHETIC-CANARY@metadata.invalid\n  age:\n    - recipient: AGE-CANARY\n      enc: WRAPPED-AGE-CANARY\n  pgp:\n    - fp: PGP-PARTIAL-CANARY\n    - enc: WRAPPED-PGP-PARTIAL-CANARY\n"
    );
    let sealed = classify(guard, yaml.as_bytes());
    assert_eq!(sealed.format, Format::SopsDocument);
    assert!(!sealed.potential_credential_field);
    assert!(sealed.credential_patterns.is_empty());
    assert_eq!(
        sealed.sops_providers.iter().collect::<Vec<_>>(),
        [Provider::Age]
    );
    let encrypted_manifest = format!(
        "apiVersion: v1\nkind: Secret\nmetadata: {{name: fixture}}\nstringData:\n  token: {SEALED}\nsops:\n  version: 3.9.4\n  mac: {SEALED}\n"
    );
    let manifest = classify(guard, encrypted_manifest.as_bytes());
    assert_eq!(manifest.format, Format::SopsDocument);
    assert!(manifest.credential_value_kinds.is_empty());

    let json = format!(
        r#"{{"sops":{{"mac":"{SEALED}","version":"3.9.4","key_groups":[{{"kms":[{{"arn":"AWS-CANARY","enc":"WRAPPED-CANARY"}}],"pgp":[{{"fp":"PGP-CANARY","enc":"WRAPPED-CANARY"}}]}},{{"gcp_kms":[{{"resource_id":"GCP-CANARY","enc":"WRAPPED-CANARY"}}],"azure_kv":[{{"vault_url":"AZURE-CANARY","enc":"WRAPPED-CANARY"}}],"hc_vault":[{{"vault_address":"VAULT-CANARY","enc":"WRAPPED-CANARY"}}]}}],"age":{{"recipient":"WRONG-SHAPE-CANARY","enc":"WRAPPED-CANARY"}}}},"list":[{{"password":"{SEALED}","token":"SYNTHETIC-CANARY","uri":"https://demo:SYNTHETIC-CANARY@fixture.invalid","authorization":"Bearer SYNTHETIC-CANARY"}}]}}"#
    );
    let mixed = classify(guard, json.as_bytes());
    assert_eq!(mixed.format, Format::SopsDocument);
    assert_eq!(
        mixed.sops_providers.iter().collect::<Vec<_>>(),
        [
            Provider::OpenPgp,
            Provider::AwsKms,
            Provider::GcpKms,
            Provider::AzureKeyVault,
            Provider::HashicorpVault
        ]
    );
    assert_eq!(
        mixed.credential_value_kinds.iter().collect::<Vec<_>>(),
        [ds_domain::formats::CredentialValueKind::Literal]
    );
    assert_eq!(
        mixed.credential_patterns.iter().collect::<Vec<_>>(),
        [
            CredentialPattern::HttpBearer,
            CredentialPattern::UriUserPassword
        ]
    );
    let snapshot = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (sealed.format, sealed.credential_value_kinds),
            (mixed.format, mixed.credential_value_kinds),
        ],
        None,
    )
    .unwrap()
    .with_credential_patterns(vec![sealed.credential_patterns, mixed.credential_patterns])
    .unwrap()
    .with_sops_providers(vec![sealed.sops_providers, mixed.sops_providers])
    .unwrap();
    let encoded = snapshot.encode().unwrap();
    let text = std::str::from_utf8(&encoded).unwrap();
    for private in ["CANARY", "Zml4dHVyZQ==", "metadata.invalid"] {
        assert!(!text.contains(private));
    }
    let rule_version = format!("\"rule_version\":{}", ds_discovery::formats::RULE_VERSION);
    for (field, replacement) in [
        (rule_version.as_str(), "\"rule_version\":55"),
        ("\"schema_version\":10", "\"schema_version\":9"),
        ("\"sops_providers\":[1,62]", "\"sops_providers\":[1]"),
        ("\"sops_providers\":[1,62]", "\"sops_providers\":[1,64]"),
        ("\"sops_providers\":[1,62]", "\"sops_providers\":[0,0]"),
    ] {
        assert!(text.contains(field));
        assert!(FormatSnapshot::decode(text.replace(field, replacement).as_bytes()).is_none());
    }
    let restored = FormatSnapshot::decode(&encoded).unwrap();
    assert_eq!(
        restored.sample_evidence(0).unwrap().observations,
        ["sops-document", "sops-age-recipient"]
    );
    let later = text.replace("2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z");
    let later = FormatSnapshot::decode(later.as_bytes()).unwrap();
    let comparison = ComparisonSnapshot::from_snapshots(&restored, &later, [0, 1]).unwrap();
    let replay = ComparisonSnapshot::decode(&comparison.encode().unwrap()).unwrap();
    let changes = replay.changes().unwrap();
    assert!(changes
        .observed_earlier_only
        .contains(&"sops-age-recipient"));
    assert!(changes
        .observed_later_only
        .contains(&"sops-aws-kms-recipient"));
    for label in [
        "credential-value-literal",
        "credential-pattern-uri-user-password",
    ] {
        let report = restored
            .credential_coverage(FormatEvidence::from_label(label).unwrap())
            .unwrap();
        assert_eq!(report.counts.observed, 1);
        assert_eq!(report.counts.no_match, 0);
        assert_eq!(report.counts.unassessed, 1);
        assert_eq!(
            report.samples[0].status,
            Status::Unassessed {
                reason: UnassessedReason::EncryptedContent
            }
        );
        assert_eq!(report.samples[1].status, Status::Observed);
    }

    for (input, expected) in [
        (format!("{{\"nested\":{json}}}"), Format::JsonObject),
        (format!("[{json}]"), Format::JsonArray),
        (format!("{json} trailing"), Format::Malformed),
        (yaml.replace("3.9.4", "invalid"), Format::Yaml),
        (
            yaml.replace(&format!("token: {SEALED}"), "token: clear"),
            Format::Yaml,
        ),
        (
            yaml.replace(&format!("mac: {SEALED}"), "mac: marker"),
            Format::Yaml,
        ),
        (format!("{yaml}  version: 3.9.4\n"), Format::Malformed),
        (format!("{yaml}---\nsecond: document\n"), Format::Malformed),
    ] {
        let hint = classify(guard, input.as_bytes());
        assert_eq!(hint.format, expected);
        assert!(hint.sops_providers.is_empty());
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn openssh_private_envelopes(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::{
        credential_coverage::{Status, UnassessedReason},
        FormatEvidence, FormatSnapshot,
    };

    fn field(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value);
    }

    let armor = |wire: &[u8]| {
        let payload = data_encoding::BASE64.encode(wire);
        let mut text = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for line in payload.as_bytes().chunks(70) {
            text.push_str(std::str::from_utf8(line).unwrap());
            text.push('\n');
        }
        text.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        text
    };
    let mut public = Vec::new();
    field(&mut public, b"ssh-ed25519");
    field(&mut public, &[25; 32]);
    let mut bcrypt = Vec::new();
    field(&mut bcrypt, b"SYNTHETIC-SALT");
    bcrypt.extend_from_slice(&16_u32.to_be_bytes());
    let envelope = |cipher, kdf, options, payload: &[u8], tag: &[u8]| {
        let mut wire = b"openssh-key-v1\0".to_vec();
        for value in [cipher, kdf, options] {
            field(&mut wire, value);
        }
        wire.extend_from_slice(&1_u32.to_be_bytes());
        field(&mut wire, &public);
        field(&mut wire, payload);
        wire.extend_from_slice(tag);
        wire
    };
    let clear = envelope(b"none", b"none", b"", &[0; 24], b"");
    let encrypted = envelope(b"aes256-ctr", b"bcrypt", &bcrypt, &[0; 32], b"");
    let authenticated = envelope(
        b"aes256-gcm@openssh.com",
        b"bcrypt",
        &bcrypt,
        &[0; 32],
        &[1; 16],
    );
    for (wire, expected) in [
        (&clear, Format::OpensshPrivateKey),
        (&encrypted, Format::OpensshEncryptedPrivateKey),
        (&authenticated, Format::OpensshEncryptedPrivateKey),
    ] {
        let hint = classify(guard, armor(wire).as_bytes());
        assert_eq!(hint.format, expected);
        assert!(hint.credential_value_kinds.is_empty());
        assert!(hint.credential_patterns.is_empty());
    }
    let mut invalid_public = clear.clone();
    let public_type = invalid_public
        .windows(b"ssh-ed25519".len())
        .position(|window| window == b"ssh-ed25519")
        .unwrap();
    invalid_public[public_type] = b'x';
    for wire in [
        &clear[..clear.len() - 1],
        &authenticated[..authenticated.len() - 1],
        &invalid_public,
        &envelope(b"none", b"bcrypt", &bcrypt, &[0; 24], b""),
        &envelope(b"aes256-ctr", b"none", b"", &[0; 32], b""),
        &envelope(
            b"aes256-ctr",
            b"bcrypt",
            &bcrypt[..bcrypt.len() - 1],
            &[0; 32],
            b"",
        ),
        &envelope(b"aes256-ctr", b"bcrypt", &bcrypt, &[0; 17], b""),
    ] {
        assert_eq!(
            classify(guard, armor(wire).as_bytes()).format,
            Format::PrivateKeyArmor
        );
    }
    let trailing = format!("{}extra text\n", armor(&encrypted));
    assert_eq!(
        classify(guard, trailing.as_bytes()).format,
        Format::PrivateKeyArmor
    );

    let report = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![(Format::OpensshEncryptedPrivateKey, Default::default())],
        None,
    )
    .unwrap();
    let bytes = report.encode().unwrap();
    let sample = FormatSnapshot::decode(&bytes)
        .unwrap()
        .sample_evidence(0)
        .unwrap();
    assert_eq!(sample.observations, ["openssh-encrypted-private-key"]);
    assert_eq!(
        sample.credential_status(FormatEvidence::PotentialCredentialField),
        Some(Status::Unassessed {
            reason: UnassessedReason::EncryptedContent
        })
    );
    let mut past: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    past["rule_version"] = serde_json::json!(56);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&past).unwrap()).is_none());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn aws_profiles(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::CredentialValueKind::*;

    let fixture = include_str!("../../../fixtures/aws-shared-profile-v1");
    let cases: &[(&str, &[_])] = &[
        (fixture, &[Reference, Literal]),
        ("[sandbox]\nAWS_ACCESS_KEY_ID = SYNTHETIC-ACCOUNT-CANARY\n", &[]),
        ("[pypi]\nusername = synthetic\naws_secret_access_key = SYNTHETIC-SECRET-CANARY\n", &[Literal]),
        ("[sandbox]\naws_secret_access_key =\naws_session_token = token with spaces\n", &[Empty, Unclassified]),
        ("[profile sandbox]\nsso_session = synthetic\n[sso-session synthetic]\nsso_start_url = https://synthetic.invalid/\n", &[Reference]),
        ("[default]\ncredential_source = EcsContainer\n", &[Reference]),
        ("[default]\ncredential_source = unknown\nsource_profile =\n", &[Empty, Unclassified]),
        ("[default]\naws_security_token : synthetic-token\n[services synthetic]\ns3 =\n  endpoint_url = https://synthetic.invalid/\n", &[Literal]),
    ];
    for (sample, expected) in cases {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, Format::AwsSharedProfile);
        assert_eq!(
            hint.credential_value_kinds.iter().collect::<Vec<_>>(),
            *expected
        );
        assert_eq!(hint.potential_credential_field, !expected.is_empty());
        let encoded = serde_json::to_string(&hint).unwrap();
        assert!(!encoded.contains("CANARY") && !encoded.contains("synthetic.invalid"));
    }
    let over_limit = format!(
        "[default]\naws_secret_access_key = synthetic\n{}",
        (0..128)
            .map(|index| format!("setting{index}=value\n"))
            .collect::<String>()
    );
    for sample in [
        "aws_secret_access_key = synthetic\n",
        "[settings]\nsource_profile = example\ncredential_process = /synthetic/NO-CANARY\n",
        "[profile example]\nregion = synthetic\n",
        "[default]\naws_session_token = synthetic\nAWS_SESSION_TOKEN = conflicting\n",
        "[default]\naws_session_token = synthetic\n[profile default]\nsource_profile = elsewhere\n",
        "[default]\naws_session_token = synthetic\n[default]\nregion = synthetic\n",
        "[profile example]\ncredential_process = /synthetic/NO-CANARY\n  unexpected continuation\n",
        "[profile example]\nsource_profile = default\ninvalid trailing syntax\n",
        "[sso-session synthetic]\naws_secret_access_key=synthetic\n",
        &over_limit,
    ] {
        assert_ne!(
            classify(guard, sample.as_bytes()).format,
            Format::AwsSharedProfile
        );
    }
}

fn gnupg_options(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::CredentialValueKind::{Empty, Literal, Reference};

    for (sample, format, kinds) in [
        (
            include_str!("../../../fixtures/gnupg-options-v1"),
            Format::GnuPgConfig,
            &[Reference][..],
        ),
        (
            include_str!("../../../fixtures/gnupg-agent-options-v1"),
            Format::GnuPgAgentConfig,
            &[Reference],
        ),
        (
            " \t# ignored\r\n\tdefault-cache-ttl 0\r\nmax-cache-ttl 60\r\n",
            Format::GnuPgAgentConfig,
            &[],
        ),
        (
            "passphrase \"SYNTHETIC-LITERAL-CANARY WITH SPACE\"\n",
            Format::GnuPgConfig,
            &[Literal],
        ),
        (
            "pinentry-mode loopback\npassphrase \"\"\npassphrase-fd 0\n",
            Format::GnuPgConfig,
            &[Empty, Reference],
        ),
        (
            "quiet\nkeyring first.kbx\nkeyring second.kbx\n",
            Format::GnuPgConfig,
            &[Reference],
        ),
    ] {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, format);
        assert_eq!(
            hint.credential_value_kinds.iter().collect::<Vec<_>>(),
            kinds
        );
        assert_eq!(hint.potential_credential_field, !kinds.is_empty());
        let encoded = serde_json::to_string(&hint).unwrap();
        for marker in ["CANARY", "AAAAAAAABBBBBBBB", "first.kbx", "second.kbx"] {
            assert!(!encoded.contains(marker));
        }
    }

    let max_flag_count = "no-keyring\n".repeat(128);
    assert_eq!(
        classify(guard, max_flag_count.as_bytes()).format,
        Format::GnuPgConfig
    );
    for sample in [
        "verbose\nquiet\n",
        "armor\n",
        "armor\ndefault-cache-ttl 100\n",
        "Host synthetic\n  IdentityFile /synthetic/fixture\n",
        "[Service]\nEnvironment=default-cache-ttl\n",
        "default-cache-ttl=80\n",
        "--default-cache-ttl 80\n",
        "keyring\n",
        "pinentry-program \"\"\n",
        "pinentry-program \"/synthetic/unfinished\n",
        "keyring /synthetic/first \\\nextra\n",
        "keyring /synthetic/first\ndefault-cache-ttl 80\n",
        "pinentry-program /synthetic/tool\nunknown-option synthetic\n",
        "trust-model unknown\n",
        "keyid-format unknown\n",
        "list-options ,,,\n",
        "enable-ssh-support true\n",
        "max-cache-ttl -1\n",
        "max-cache-ttl 4294967296\n",
        "passphrase-fd 2147483648\n",
        "pinentry-mode ask\rpassphrase file\n",
        &"no-keyring\n".repeat(129),
        &format!("keyring {}\n", "x".repeat(4096)),
        &format!("{}no-keyring\n", " ".repeat(4096)),
    ] {
        assert!(!matches!(
            classify(guard, sample.as_bytes()).format,
            Format::GnuPgConfig | Format::GnuPgAgentConfig
        ));
    }
}

fn xml_configuration(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format::*};
    use ds_domain::formats::{CredentialValueKind::*, FormatSnapshot};

    let cases: &[(&str, _, &[_])] = &[
        ("<configuration/>", XmlDocument, &[]),
        ("<configuration status=\"password\"><!-- <password>example</password> --></configuration>", XmlDocument, &[]),
        ("<?xml version='1.0' encoding='UTF-8'?><configuration><password/></configuration>", XmlDocument, &[Empty]),
        ("<configuration><add value='&#36;{CANARY_REF}' key='api&#95;key'/></configuration>", XmlDocument, &[Reference]),
        ("<properties><entry key='db.password'>literal&amp;<![CDATA[value]]></entry></properties>", XmlDocument, &[Literal]),
        ("<configuration><property name='client.secret' value='demo'/><client token='${CANARY_REF}'/><secret><reference/></secret></configuration>", XmlDocument, &[Reference, Literal, Unclassified]),
        ("<configuration><add name='token' key='display' value='demo'/></configuration>", XmlDocument, &[]),
        ("<configuration><token value='fixed'>another</token></configuration>", XmlDocument, &[Unclassified]),
        ("<configuration><password>value</configuration>", Malformed, &[]),
        ("<configuration><password token='one' token='two'/></configuration>", Malformed, &[]),
        ("<configuration password='one'name='two'/>", Malformed, &[]),
        ("<?xml version='1.0'encoding='UTF-8'?><configuration password='demo'/>", Malformed, &[]),
        ("<configuration/><token>another root</token>", Malformed, &[]),
        ("<configuration><token>&undefined;</token></configuration>", Malformed, &[]),
        ("<configuration password='&#0;'/>", Malformed, &[]),
        ("<configuration password='dangling&'/>", Malformed, &[]),
        ("<!DOCTYPE configuration SYSTEM 'http://example.invalid/config.dtd'><configuration password='demo'/>", Malformed, &[]),
        ("<?xml version='1.0' encoding='ISO-8859-1'?><configuration password='demo'/>", Malformed, &[]),
        ("<?xml version='1.0'?><settings><servers><server><id>example</id><password>demo</password></server></servers></settings>", MavenSettings, &[Literal]),
    ];
    for (input, format, kinds) in cases {
        let hint = classify(guard, input.as_bytes());
        assert_eq!(hint.format, *format, "{input}");
        assert!(
            hint.credential_value_kinds.iter().eq(kinds.iter().copied()),
            "{input}"
        );
    }

    let utf16 = "<?xml version='1.0' encoding='UTF-16'?><config password='example'/>";
    let mut little_endian = vec![0xff, 0xfe];
    little_endian.extend(utf16.encode_utf16().flat_map(u16::to_le_bytes));
    let hint = classify(guard, &little_endian);
    assert_eq!(hint.format, XmlDocument);
    assert!(hint.credential_value_kinds.iter().eq([Literal]));

    let exact = format!("<root><password>{}</password></root>", "x".repeat(1024));
    let long = exact.replacen("</password>", "x</password>", 1);
    let deep = format!("{}<password/>{}", "<r>".repeat(16), "</r>".repeat(16));
    let many_attributes = (0..33).map(|i| format!(" p{i}='x'")).collect::<String>();
    let wide = format!("<r{many_attributes}/>");
    let many_events = format!("<r>{}</r>", "<e/>".repeat(1024));
    assert_eq!(classify(guard, exact.as_bytes()).format, XmlDocument);
    for input in [long, deep, wide, many_events] {
        let hint = classify(guard, input.as_bytes());
        assert_eq!(hint.format, DocumentLimit);
        assert!(!hint.potential_credential_field);
    }

    let snapshot = FormatSnapshot::with_credential_values(
        "2099-01-01T00:00:00Z",
        vec![(hint.format, hint.credential_value_kinds)],
        None,
    )
    .unwrap();
    let mut wire = serde_json::to_value(snapshot).unwrap();
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_some());
    wire["rule_version"] = 59.into();
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_some());
    wire["rule_version"] = 58.into();
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
}

fn xml_connection_strings(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format::*};
    use ds_domain::formats::{
        credential_coverage::{Status, UnassessedReason},
        CredentialValueKind::*,
        FormatEvidence, FormatSnapshot,
    };

    let cases: &[(&str, _, &[_])] = &[
        ("<configuration><connectionStrings><add name='fixture' connectionString='Server=host.invalid;Password=SYNTHETIC-CANARY;Database=demo'/></connectionStrings></configuration>", XmlDocument, &[Literal]),
        ("<connectionStrings><add connectionString=' ; pWD = &#36;{CANARY_REF} ;; Database=demo;'/></connectionStrings>", XmlDocument, &[Reference]),
        ("<connectionStrings><add connectionString='Server=host.invalid;Pwd=;Database=demo'/></connectionStrings>", XmlDocument, &[Empty]),
        (r#"<connectionStrings><add connectionString="Password='';Database=demo"/></connectionStrings>"#, XmlDocument, &[Empty]),
        (r#"<connectionStrings><add connectionString="Password='  ';Database=demo"/></connectionStrings>"#, XmlDocument, &[Literal]),
        (r#"<connectionStrings><add connectionString="Password='one;two''three=example';Database=demo"/></connectionStrings>"#, XmlDocument, &[Literal]),
        ("<connectionStrings><add connectionString='Pwd=&quot;one;two&quot;&quot;three&quot;;Database=demo'/></connectionStrings>", XmlDocument, &[Literal]),
        (r#"<connectionStrings><add connectionString="Server='case; password=example';Integrated Security=True"/></connectionStrings>"#, XmlDocument, &[]),
        ("<connectionStrings><add connectionString='Password=one;PWD=${CANARY_REF}'/></connectionStrings>", XmlDocument, &[Unclassified]),
        ("<connectionStrings><add connectionString='Password=one;Database'/></connectionStrings>", XmlDocument, &[Unclassified]),
        ("<connectionStrings><add connectionString='Pwd==one'/></connectionStrings>", XmlDocument, &[Unclassified]),
        ("<connectionStrings><add connectionString='Pwd={one;two};Database=demo'/></connectionStrings>", XmlDocument, &[Unclassified]),
        (r#"<connectionStrings><add connectionString="Password='one"/></connectionStrings>"#, XmlDocument, &[Unclassified]),
        (r#"<connectionStrings><add connectionString="Password='one'Database=demo"/></connectionStrings>"#, XmlDocument, &[Unclassified]),
        ("<connectionStrings><add connectionString='${CANARY_REF}'/></connectionStrings>", XmlDocument, &[Unclassified]),
        ("<connectionStrings configSource='external-config'/>", XmlDocument, &[]),
        ("<configuration><appSettings><add connectionString='Password=CANARY'/></appSettings></configuration>", XmlDocument, &[]),
        ("<configuration><wrapper><connectionStrings><add connectionString='Password=CANARY'/></connectionStrings></wrapper></configuration>", XmlDocument, &[]),
        ("<connectionStrings><remove connectionString='Password=CANARY'/></connectionStrings>", XmlDocument, &[]),
        ("<connectionStrings><add connectionString='Password=one'/><add connectionString='Pwd=${CANARY_REF}'/></connectionStrings>", XmlDocument, &[Reference, Literal]),
        ("<connectionStrings><add connectionString='Password=one'></connectionStrings>", Malformed, &[]),
    ];
    for (input, format, kinds) in cases {
        let hint = classify(guard, input.as_bytes());
        assert_eq!(hint.format, *format, "{input}");
        assert!(
            hint.credential_value_kinds.iter().eq(kinds.iter().copied()),
            "{input}"
        );
    }

    let report = FormatSnapshot::with_credential_values(
        "2099-01-01T00:00:00Z",
        vec![
            (XmlDocument, Unclassified.into()),
            (XmlDocument, {
                let mut kinds = Unclassified.into();
                kinds |= Literal.into();
                kinds
            }),
        ],
        None,
    )
    .unwrap();
    let literal = FormatEvidence::CredentialValue(Literal);
    let coverage = report.credential_coverage(literal).unwrap();
    assert_eq!(
        (coverage.counts.observed, coverage.counts.unassessed),
        (1, 1)
    );
    let first = report.sample_evidence(0).unwrap();
    assert_eq!(
        first.credential_status(literal),
        Some(Status::Unassessed {
            reason: UnassessedReason::UnclassifiedValue,
        })
    );
    assert_eq!(
        first.credential_status(FormatEvidence::CredentialValue(Unclassified)),
        Some(Status::Observed)
    );
    let mut archived = serde_json::to_value(report).unwrap();
    archived["rule_version"] = 59.into();
    let previous = FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).unwrap();
    assert_eq!(
        previous
            .credential_coverage(literal)
            .unwrap()
            .counts
            .no_match,
        1
    );
}

fn credential_patterns(guard: &ds_isolation::MemoryGuard) {
    use data_encoding::{BASE64, BASE64URL_NOPAD};
    use ds_discovery::formats::classify;
    use ds_domain::formats::CredentialPattern::*;

    let signature = BASE64URL_NOPAD.encode(&[0x5a; 32]);
    let payload = BASE64URL_NOPAD.encode(br#"{"sub":"SYNTHETIC-CLAIM-CANARY"}"#);
    let token_with = |header: &[u8], payload: &str| {
        format!("{}.{payload}.{signature}", BASE64URL_NOPAD.encode(header))
    };
    let token = token_with(
        br#"{"alg":"HS256","typ":"JWT","kid":"SYNTHETIC-HEADER"}"#,
        &payload,
    );
    let basic = BASE64.encode(b"fixture-user:SYNTHETIC-BASIC-CANARY");
    let trace =
        format!("Synthetic trace\nAuthorization: Basic {basic}\naUTHORIZATION: bEaReR {token}\n");
    let hint = classify(guard, trace.as_bytes());
    assert_eq!(
        hint.credential_patterns.iter().collect::<Vec<_>>(),
        [HttpBasic, HttpBearer, CompactJwt]
    );
    assert!(!hint.potential_credential_field);
    let output = serde_json::to_string(&hint).unwrap();
    for forbidden in [
        token.as_str(),
        basic.as_str(),
        "SYNTHETIC-CLAIM-CANARY",
        "fixture-user",
        "SYNTHETIC-HEADER",
    ] {
        assert!(!output.contains(forbidden));
    }
    let json = format!(r#"{{"message":"{token}"}}"#);
    assert_eq!(
        classify(guard, json.as_bytes())
            .credential_patterns
            .iter()
            .collect::<Vec<_>>(),
        [CompactJwt]
    );
    let little: Vec<_> = [0xff, 0xfe]
        .into_iter()
        .chain(trace.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert_eq!(classify(guard, &little), hint);

    for text in [
        format!("token {token}="),
        format!("token {token}.extra"),
        token_with(br#"{"alg":"none"}"#, &payload),
        token_with(br#"{"alg":"HS256","alg":"HS512"}"#, &payload),
        token_with(br#"["HS256",true,false]"#, &payload),
        token_with(br#"{"alg":"HS256","crit":null}"#, &payload),
        token_with(br#"{"alg":"HS256"}"#, &BASE64URL_NOPAD.encode(b"[]")),
        token_with(
            br#"{"alg":"HS256"}"#,
            &BASE64URL_NOPAD.encode(b"{} trailing"),
        ),
        format!("Authorization: Basic {}", BASE64.encode(b"user:")),
        "X-Authorization: Bearer synthetic".into(),
        "Authorization: Bearer two words".into(),
        "Authorization: Basic hello=world".into(),
        format!("\0{trace}"),
        format!("-----BEGIN CERTIFICATE-----\n{trace}"),
    ] {
        assert!(classify(guard, text.as_bytes())
            .credential_patterns
            .is_empty());
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn credential_uris(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::classify;
    use ds_domain::formats::CredentialPattern::UriUserPassword;

    for text in [
        "DATABASE_URL=postgresql://fixture-user:SYNTHETIC%40URI-CANARY@db.example.invalid:5432/work",
        r#"{"uri":"rediss://fixture-user:SYNTHETIC-URI-CANARY@[2001:db8::1]:6380/1"}"#,
        "uri: 'mongodb://fixture-user:SYNTHETIC-URI-CANARY@db1.example.invalid:27017,db2.example.invalid/work'",
        "uri = \"https://fixture-user:SYNTHETIC-URI-CANARY@web.example.invalid/search?q=value\"",
        "Template sample AMQPS://fixture-user:SYNTHETIC-URI-CANARY@queue.example.invalid/",
        "uri=ftp://fixture-user:SYNTHETIC-URI-CANARY@files.example.invalid./data",
    ] {
        let hint = classify(guard, text.as_bytes());
        assert!(hint.credential_patterns.iter().any(|pattern| pattern == UriUserPassword));
        assert!(!hint.potential_credential_field);
        let wire = serde_json::to_string(&hint).unwrap();
        for marker in ["fixture-user", "CANARY", "example.invalid", "2001:db8", "postgresql://"] {
            assert!(!wire.contains(marker));
        }
    }

    for text in [
        "postgresql://host.example.invalid/user:password@other.example.invalid",
        "postgresql://host.example.invalid?auth=user:password@other.example.invalid",
        "postgresql://user@host.example.invalid",
        "postgresql://user:@host.example.invalid",
        "postgresql://:password@host.example.invalid",
        "postgresql://user:${VARIABLE}@host.example.invalid",
        "postgresql://user:example%@host.example.invalid",
        "postgresql://user:example%4@host.example.invalid",
        "postgresql://user:example%zz@host.example.invalid",
        "postgresql://user:password@",
        "postgresql://user:p@ss@host.example.invalid",
        "postgresql://user:password@host.example.invalid:65536",
        "postgresql://user:password@host.example.invalid:+80",
        "postgresql://user:password@[2001:db8::1:5432",
        "postgresql://user:password@[2001:db8::z]:5432",
        "postgresql://user:password@host.example.invalid..",
        "mongodb://user:password@db.example.invalid,/data",
        "unknown://user:password@host.example.invalid",
        "other_postgres://user:password@host.example.invalid",
        "épostgres://user:password@host.example.invalid",
        "-----BEGIN CERTIFICATE-----\nhttps://user:password@host.example.invalid",
    ] {
        assert!(
            !classify(guard, text.as_bytes())
                .credential_patterns
                .iter()
                .any(|pattern| pattern == UriUserPassword),
            "{text}"
        );
    }
    let oversized_authority = format!("postgres://user:{}@host.example.invalid", "x".repeat(1024));
    assert!(classify(guard, oversized_authority.as_bytes())
        .credential_patterns
        .is_empty());
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn gradle_properties(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::CredentialValueKind::{Empty, Literal, Reference, Unclassified};

    let fixture = include_bytes!("../../../fixtures/gradle-properties-v1");
    let hint = classify(guard, fixture);
    assert_eq!(hint.format, Format::GradleProperties);
    assert_eq!(
        hint.credential_value_kinds.iter().collect::<Vec<_>>(),
        [Empty, Reference, Literal, Unclassified]
    );
    let wire = serde_json::to_string(&hint).unwrap();
    for private in [
        "CANARY",
        "FIXTURE_TOKEN",
        "repoPassword",
        "trustStorePassword",
    ] {
        assert!(!wire.contains(private));
    }

    for (sample, expected) in [
        ("org.gradle.parallel=true", None),
        ("systemProp.javax.net.ssl.trustStore=NONE", None),
        ("systemProp.javax.net.ssl.keyStore=fixture.jks", Some(Reference)),
        (r"systemProp.https.proxyPass\u0077ord=synthetic", Some(Literal)),
        ("# fixture\rorg.gradle.parallel true\r\nrepoPass\\\r\n  word: 🧪", Some(Literal)),
        ("org.gradle.parallel=true\norg.gradle.jvmargs=-Djavax.net.ssl.trustStorePassword='synthetic JVM value'", Some(Literal)),
        (r"org\u002egradle\u002eproject.uploadToken = \uD83E\uDDEA", Some(Literal)),
    ] {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, Format::GradleProperties, "{sample}");
        assert!(hint.credential_value_kinds.iter().eq(expected), "{sample}");
    }

    let mut wide = String::from("org.gradle.parallel=true\n");
    for n in 0..127 {
        wide.push_str(&format!("property{n}=true\n"));
    }
    assert_eq!(
        classify(guard, wide.as_bytes()).format,
        Format::GradleProperties
    );
    wide.push_str("overflow=true");
    for sample in [
        "repositories.password = 'synthetic'",
        "# org.gradle.parallel=true\nrepositories.password = 'synthetic'",
        "---\norg.gradle.parallel: true\nrepoPassword: synthetic",
        "org.gradle.parallel=true\nrepoPassword=x\nrepoPass\\u0077ord=y",
        "org.gradle.parallel=true\nrepoPassword=\\u0G12",
        "org.gradle.parallel=true\nrepoPassword=\\uD83E",
        "org.gradle.parallel=true\nrepoPassword=unfinished\\",
        &wide,
    ] {
        assert_ne!(
            classify(guard, sample.as_bytes()).format,
            Format::GradleProperties
        );
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn java_properties(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::{
        credential_coverage::{Status, UnassessedReason},
        CredentialValueKind::{Empty, Literal, Reference, Unclassified},
        FormatEvidence, FormatSnapshot,
    };

    for (sample, expected) in [
        (
            "spring.datasource.password=${SYNTHETIC_DB_PASSWORD}",
            Reference,
        ),
        ("service.smtp.password=CANARY", Literal),
        ("service.smtp.password=", Empty),
        (r"fixture\u002edb\u002epassword=\uD83E\uDDEA", Literal),
        ("! fixture\r\nservice.smtp.pass\\\r\n  word=CANARY", Literal),
        (r"service.smtp.password=\ ", Literal),
        (
            r"service.smtp.password=\ ${SYNTHETIC_DB_PASSWORD}",
            Unclassified,
        ),
        (
            "service.smtp.password=${SYNTHETIC_DB_PASSWORD:CANARY}",
            Unclassified,
        ),
    ] {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, Format::JavaProperties, "{sample}");
        assert!(
            hint.credential_value_kinds.iter().eq([expected]),
            "{sample}"
        );
        let output = serde_json::to_string(&hint).unwrap();
        assert!(!output.contains("CANARY") && !output.contains("SYNTHETIC_DB_PASSWORD"));
    }

    let mut over_limit = String::from("service.smtp.password=CANARY\n");
    for index in 0..128 {
        over_limit.push_str(&format!("setting{index}=true\n"));
    }
    for unsupported in [
        "service.smtp.debug=yes",
        "# service.smtp.password=CANARY",
        "service.smtp.password=CANARY\nunsupported prose",
        "service.smtp.password=CANARY\nservice.smtp.password=other",
        "service.smtp.password=CANARY\nservice.smtp.pass\\u0077ord=other",
        "service.smtp.password=CANARY\nservice.smtp.other=\\uD83E",
        "service.smtp.password=CANARY\nservice.smtp.other=truncated\\",
        &over_limit,
    ] {
        let hint = classify(guard, unsupported.as_bytes());
        assert_ne!(hint.format, Format::JavaProperties, "{unsupported}");
        assert!(!hint.potential_credential_field, "{unsupported}");
    }
    for (sample, expected) in [
        ("service.smtp.password=\"CANARY\"", Format::Toml),
        ("service.smtp.password: CANARY", Format::Yaml),
        (
            "org.gradle.parallel=true\nservice.smtp.password=CANARY",
            Format::GradleProperties,
        ),
        ("SMTP_PASSWORD=CANARY", Format::AssignmentText),
    ] {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, expected, "{sample}");
        assert!(hint.credential_value_kinds.iter().eq([Literal]));
    }

    let hint = classify(guard, b"service.smtp.password=${ENV:CANARY}");
    let snapshot = hint.to_snapshot("2026-03-01T00:00:00Z").unwrap();
    let mut projection = serde_json::to_value(snapshot).unwrap();
    let stored = FormatSnapshot::decode(&serde_json::to_vec(&projection).unwrap()).unwrap();
    let coverage = stored
        .credential_coverage(FormatEvidence::CredentialValue(Literal))
        .unwrap();
    assert_eq!(
        coverage.samples[0].status,
        Status::Unassessed {
            reason: UnassessedReason::UnclassifiedValue
        }
    );
    projection["rule_version"] = 60.into();
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&projection).unwrap()).is_none());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn cargo_registry_credentials(guard: &ds_isolation::MemoryGuard) {
    use ds_discovery::formats::{classify, Format};
    use ds_domain::formats::CredentialValueKind::{Empty, Literal, Unclassified};

    let fixture = include_bytes!("../../../fixtures/cargo-registry-credentials-v1");
    let hint = classify(guard, fixture);
    assert_eq!(hint.format, Format::CargoRegistryCredentials);
    assert!(hint.credential_value_kinds.iter().eq([Empty, Literal]));
    let wire = serde_json::to_string(&hint).unwrap();
    for private in ["CANARY", "fixture_cargo_alias", "CARGO_PLACEHOLDER"] {
        assert!(!wire.contains(private));
    }

    for (sample, expected) in [
        ("[registry]\ntoken = ''", Empty),
        ("[registries.sandbox]\ntoken = ' '", Literal),
        ("registries.'sandbox'.token = '${TOKEN}'", Literal),
        ("registry = { token = 'fixture' }", Literal),
        ("[registry]\ntoken = 'fixture' # comment", Literal),
        (
            "[registries.sandbox] # table comment\ntoken = 'fixture'",
            Literal,
        ),
    ] {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, Format::CargoRegistryCredentials, "{sample}");
        assert!(
            hint.credential_value_kinds.iter().eq([expected]),
            "{sample}"
        );
    }

    for (sample, kinds) in [
        ("[registry]\ntoken = 2", vec![Unclassified]),
        ("[registry]\ntoken = ['example']", vec![Unclassified]),
        ("[[registry]]\ntoken = 'example'", vec![Literal]),
        (
            "[registry]\ntoken = 'example'\ndefault = 'sandbox'",
            vec![Literal],
        ),
        (
            "[registries.\"invalid name\"]\ntoken = 'example'",
            vec![Literal],
        ),
        (
            "[registry]\ntoken = 'example'\n[unrelated]\npassword = ''",
            vec![Empty, Literal],
        ),
        (
            "[registries.sandbox]\ncredential-provider = 'synthetic-helper'",
            vec![],
        ),
        (
            "[unrelated.registries.sandbox]\ntoken = 'other'",
            vec![Literal],
        ),
        (
            "[registry]\ntoken = { value = 'other' }",
            vec![Unclassified],
        ),
    ] {
        let hint = classify(guard, sample.as_bytes());
        assert_eq!(hint.format, Format::Toml, "{sample}");
        assert!(hint.credential_value_kinds.iter().eq(kinds), "{sample}");
    }

    let duplicate = b"[registry]\ntoken = 'fixture'\n\"to\\u006ben\" = 'duplicate'";
    let hint = classify(guard, duplicate);
    assert_eq!(hint.format, Format::Malformed);
    assert!(hint.credential_value_kinds.is_empty());

    let wide: String = (0..129)
        .map(|registry| format!("registries.fixture{registry}.token = 'example'\n"))
        .collect();
    let hint = classify(guard, wide.as_bytes());
    assert_eq!(hint.format, Format::DocumentLimit);
    assert!(hint.credential_value_kinds.is_empty());

    let utf16: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(
            "[registry]\ntoken = 'fixture'"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    assert_eq!(classify(guard, &utf16).format, Format::Toml);
}
