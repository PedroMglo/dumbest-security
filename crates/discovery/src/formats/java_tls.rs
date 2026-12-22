//! Static JSSE file properties in JVM options and Java-style property files.
use super::{Format, Hint};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::{
        java_properties,
        selected_file_lineage::{
            file_reference, format_snapshot, project_recorded, project_selected, targets,
        },
    },
    ds_domain::formats::lineage::{java_tls_files::JavaTlsFiles, FileReference, FormatLineage},
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::{Component, Path},
    zeroize::Zeroizing,
};

const KEY_STORE: &str = "javax.net.ssl.keyStore";
const TRUST_STORE: &str = "javax.net.ssl.trustStore";

pub(super) fn is_store_path(key: &str) -> bool {
    matches!(key, KEY_STORE | TRUST_STORE)
}

pub(crate) fn is_store_password(key: &str) -> bool {
    matches!(
        key,
        "javax.net.ssl.keyStorePassword" | "javax.net.ssl.trustStorePassword"
    )
}

#[derive(Default)]
struct Properties<T> {
    key_store: Option<T>,
    key_store_type: Option<T>,
    trust_store: Option<T>,
    trust_store_type: Option<T>,
}

impl<T> Properties<T> {
    fn record(&mut self, key: &str, value: impl FnOnce() -> T) {
        let slot = match key {
            KEY_STORE => &mut self.key_store,
            "javax.net.ssl.keyStoreType" => &mut self.key_store_type,
            TRUST_STORE => &mut self.trust_store,
            "javax.net.ssl.trustStoreType" => &mut self.trust_store_type,
            _ => return,
        };
        *slot = Some(value());
    }

    fn has_store(&self) -> bool {
        self.key_store.is_some() || self.trust_store.is_some()
    }
}

pub(super) struct Argument<'a> {
    pub(super) head: &'a str,
    pub(super) quoted_value: Option<&'a str>,
}

fn separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

pub(super) fn argument<'a>(input: &mut &'a str) -> Option<Option<Argument<'a>>> {
    loop {
        *input = input.trim_start_matches(separator);
        if !input.starts_with('#') {
            break;
        }
        *input = &input[input.find(['\n', '\r']).unwrap_or(input.len())..];
    }
    if input.is_empty() {
        return Some(None);
    }
    let end = input
        .find(|c| separator(c) || matches!(c, '\'' | '"' | '\\' | '#'))
        .unwrap_or(input.len());
    let (head, tail) = input.split_at(end);
    if let Some(quote @ ('\'' | '"')) = tail.chars().next() {
        if !head.is_empty() && !head.ends_with('=') {
            return None;
        }
        let content = &tail[1..];
        let (quoted, remaining) = content.split_once(quote)?;
        if quoted.contains(['\\', '\r', '\n']) || !remaining.chars().next().is_none_or(separator) {
            return None;
        }
        *input = remaining;
        return Some(Some(if head.is_empty() {
            Argument {
                head: quoted,
                quoted_value: None,
            }
        } else {
            Argument {
                head,
                quoted_value: Some(quoted),
            }
        }));
    }
    if !tail.chars().next().is_none_or(separator) {
        return None;
    }
    *input = tail;
    Some(Some(Argument {
        head,
        quoted_value: None,
    }))
}

fn properties(mut input: &str) -> Option<Properties<&str>> {
    if !input.contains("-Djavax.net.ssl.") {
        return None;
    }
    let mut result = Properties::default();
    while let Some(Argument { head, quoted_value }) = argument(&mut input)? {
        if head.starts_with('@') || head.is_empty() {
            return None;
        }
        if !head.starts_with('-')
            || matches!(head, "-jar" | "-m" | "--module")
            || head.starts_with("--module=")
        {
            break;
        }
        if let Some(property) = head.strip_prefix("-D") {
            let (name, value) = property.split_once('=').unwrap_or((property, ""));
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return None;
            }
            result.record(name, || quoted_value.unwrap_or(value));
            continue;
        }
        other_option(head, &mut input)?;
    }
    result.has_store().then_some(result)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn file_properties(text: &str) -> Option<Properties<Zeroizing<String>>> {
    let mut result = Properties::default();
    java_properties::visit(
        text.trim_start_matches('\u{feff}'),
        |key, value, _has_equals| {
            result.record(key, || Zeroizing::new(value.to_owned()));
            Some(())
        },
    )?;
    result.has_store().then_some(result)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Properties<Zeroizing<String>> {
    fn borrowed(&self) -> Properties<&str> {
        Properties {
            key_store: self.key_store.as_deref().map(String::as_str),
            key_store_type: self.key_store_type.as_deref().map(String::as_str),
            trust_store: self.trust_store.as_deref().map(String::as_str),
            trust_store_type: self.trust_store_type.as_deref().map(String::as_str),
        }
    }
}

pub(super) fn other_option(head: &str, input: &mut &str) -> Option<()> {
    let name = head.split_once('=').map_or(head, |(name, _)| name);
    if matches!(
        name,
        "-cp"
            | "-classpath"
            | "--class-path"
            | "-p"
            | "--module-path"
            | "--upgrade-module-path"
            | "--add-modules"
            | "--limit-modules"
            | "--add-reads"
            | "--add-exports"
            | "--add-opens"
            | "--patch-module"
            | "--enable-native-access"
    ) {
        if head == name {
            if argument(input)??.head.starts_with('-') {
                return None;
            }
        } else if !name.starts_with("--") {
            return None;
        }
    } else if !(head.starts_with("-X")
        || head.starts_with("-verbose:")
        || head.starts_with("-javaagent:")
        || head.starts_with("-agentlib:")
        || head.starts_with("-agentpath:")
        || matches!(
            head,
            "-ea" | "-da" | "-esa" | "-dsa" | "-server" | "-client" | "--enable-preview"
        ))
    {
        return None;
    }
    Some(())
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    properties(input)?;
    Some(Hint::new(Format::JavaTlsArguments, Default::default()))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_java_tls_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_java_tls_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |samples| project(samples, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn is_file_store_type(kind: &str) -> bool {
    ["JKS", "JCEKS", "PKCS12"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(kind))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let bytes = files.first()?.1;
    let source = std::str::from_utf8(bytes).ok()?;
    let hint = super::detect(bytes);
    let decoded;
    let fields = match hint.format {
        Format::JavaTlsArguments => properties(source)?,
        Format::JavaTlsProperties => {
            decoded = file_properties(source)?;
            decoded.borrowed()
        }
        _ => return None,
    };
    let targets = targets(files)?;
    let resolve = |value: &str, store_type: Option<&str>| {
        if value.is_empty() {
            return FileReference::Empty {};
        }
        if value == "NONE"
            || value != value.trim()
            || value.chars().any(char::is_control)
            || Path::new(value)
                .components()
                .any(|part| part == Component::ParentDir)
            || store_type.is_some_and(|kind| !is_file_store_type(kind))
        {
            FileReference::Deferred {}
        } else {
            file_reference(Some(value), base, &targets)
        }
    };
    let store_roles = JavaTlsFiles {
        key_store: fields
            .key_store
            .map(|value| resolve(value, fields.key_store_type)),
        trust_store: fields
            .trust_store
            .map(|value| resolve(value, fields.trust_store_type)),
    };
    FormatLineage::from_java_tls_files(format_snapshot(files, hint, at)?, store_roles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_jvm_properties_and_uses_the_last_declaration() {
        let fields = properties(concat!(
            "# -Djavax.net.ssl.keyStore=comment\r\n",
            "-cp \"build classes\" -Xms16m\n",
            "\"-Djavax.net.ssl.trustStore=authority with space\"\n",
            "-Djavax.net.ssl.keyStore=previous -Djavax.net.ssl.keyStore='current key'\n",
            "-Djavax.net.ssl.keyStoreType=JKS -Djavax.net.ssl.keyStorePassword=ignored\n",
            "-jar launcher.jar -Djavax.net.ssl.keyStore=application-argument\n",
        ))
        .unwrap();
        assert_eq!(fields.key_store, Some("current key"));
        assert_eq!(fields.trust_store, Some("authority with space"));
        assert_eq!(fields.key_store_type, Some("JKS"));
        assert_eq!(
            properties("-Djavax.net.ssl.keyStore").unwrap().key_store,
            Some("")
        );
        assert!(properties("Launcher -Djavax.net.ssl.keyStore=decoy").is_none());
        assert!(properties("-cp -Djavax.net.ssl.trustStore=decoy").is_none());
        assert!(properties("@external -Djavax.net.ssl.keyStore=decoy").is_none());
        assert!(properties("-Djavax.net.ssl.keyStore=\"unfinished").is_none());
        assert!(properties("-Djavax.net.ssl.keyStore=x#partial").is_none());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn resolves_only_file_backed_literal_references_against_the_explicit_base() {
        let at = "2026-03-01T00:00:00Z";
        let base = Path::new("/synthetic");
        let file = Path::new("/synthetic/store");
        let run = |source: &str| {
            project(
                &[
                    (Path::new("/synthetic/args"), source.as_bytes()),
                    (file, b""),
                ],
                at,
                Some(base),
            )
            .unwrap()
        };
        let shared =
            run("-Djavax.net.ssl.keyStore=store -Djavax.net.ssl.trustStore=/synthetic/store");
        assert_eq!(shared.reference_count(), 1);
        assert!(shared
            .graph()
            .unwrap()
            .graph()
            .observations
            .iter()
            .any(|evidence| evidence.rule_id == "synthetic.java-key-and-trust-store-file.v1"));
        let deferred = run("-Djavax.net.ssl.keyStore=store -Djavax.net.ssl.keyStoreType=PKCS11 -Djavax.net.ssl.trustStore=NONE");
        let fields = deferred.java_tls_files().unwrap();
        assert_eq!(fields.key_store, Some(FileReference::Deferred {}));
        assert_eq!(fields.trust_store, Some(FileReference::Deferred {}));
        let unresolved =
            run("-Djavax.net.ssl.keyStore=absent -Djavax.net.ssl.trustStore=../synthetic/store");
        let fields = unresolved.java_tls_files().unwrap();
        assert_eq!(fields.key_store, Some(FileReference::Unselected {}));
        assert_eq!(fields.trust_store, Some(FileReference::Deferred {}));
        let empty = run("-Djavax.net.ssl.keyStore=\"\" -Djavax.net.ssl.trustStore=\" \"");
        let fields = empty.java_tls_files().unwrap();
        assert_eq!(fields.key_store, Some(FileReference::Empty {}));
        assert_eq!(fields.trust_store, Some(FileReference::Deferred {}));
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn properties_replay_only_declared_file_roles_and_keep_the_source_kind() {
        use ds_domain::formats::CredentialValueKind::Literal;

        let base = Path::new("/synthetic");
        let run = |source: &str, base| {
            project(
                &[
                    (Path::new("/synthetic/config"), source.as_bytes()),
                    (Path::new("/synthetic/key CANARY"), b""),
                ],
                "2026-03-01T00:00:00Z",
                base,
            )
        };
        let src = concat!(
            "! static properties\r\n",
            "javax.net.ssl.keyStore=key\\\r\n  \\u0020CANARY\r\n",
            "javax.net.ssl.keyStoreType=JKS\n",
            "javax.net.ssl.keyStorePassword=PASSWORD-CANARY\n",
            "javax.net.ssl.trustStore=/synthetic/key CANARY\n",
        );
        let lineage = run(src, Some(base)).unwrap();
        let stores = lineage.java_tls_files().unwrap();
        assert_eq!(
            stores.key_store,
            Some(FileReference::Selected { occurrence: 1 })
        );
        assert_eq!(stores.trust_store, stores.key_store);
        assert_eq!(lineage.reference_count(), 1);
        let mut wire = serde_json::to_value(&lineage).unwrap();
        assert!(!wire.to_string().contains("CANARY"));
        let replay = FormatLineage::decode(&serde_json::to_vec(&wire).unwrap()).unwrap();
        assert!(replay
            .graph()
            .unwrap()
            .graph()
            .observations
            .iter()
            .any(|evidence| { evidence.rule_id == "synthetic.java-properties-source.v1" }));
        assert!(super::super::detect(src.as_bytes())
            .credential_value_kinds
            .iter()
            .eq([Literal]));
        assert_eq!(wire["format"]["samples"][0][0], "java_tls_properties");
        wire["format"]["rule_version"] = 61.into();
        assert!(FormatLineage::decode(&serde_json::to_vec(&wire).unwrap()).is_none());

        let without_base = run(src, None).unwrap();
        assert_eq!(
            without_base.java_tls_files().unwrap().key_store,
            Some(FileReference::Deferred {})
        );
        for (setting, expected) in [
            ("javax.net.ssl.keyStore=\n", FileReference::Empty {}),
            (
                "javax.net.ssl.keyStore=missing\n",
                FileReference::Unselected {},
            ),
            (
                "javax.net.ssl.keyStore=../synthetic/key CANARY\n",
                FileReference::Deferred {},
            ),
            (
                "javax.net.ssl.keyStore=${PATH_CANARY}\n",
                FileReference::Deferred {},
            ),
            (
                "javax.net.ssl.keyStore=key CANARY\njavax.net.ssl.keyStoreType=PKCS11\n",
                FileReference::Deferred {},
            ),
        ] {
            let report = run(setting, Some(base)).unwrap();
            assert_eq!(report.java_tls_files().unwrap().key_store, Some(expected));
        }
        for unsupported in [
            "javax.net.ssl.keyStore=\"key CANARY\"", // Valid TOML has different quoting semantics.
            "javax.net.ssl.keyStore: key CANARY",    // A valid YAML document stays YAML.
            "javax.net.ssl.keyStore=key CANARY\njavax.net.ssl.key\\u0053tore=other",
            "javax.net.ssl.keyStore=key CANARY\njavax.net.ssl.other=unfinished\\",
        ] {
            assert!(run(unsupported, Some(base)).is_none());
        }
    }
}
