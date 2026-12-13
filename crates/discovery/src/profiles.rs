//! Versioned, static, filename/path-only routing hints. No I/O.
//! An unmatched file is not a clean file. Parser labels are planned
//! capabilities, not enabled content readers or proof of a file's contents.
use ds_domain::CandidateKind;
use serde::Serialize;
use std::path::Path;

pub const REGISTRY_VERSION: u32 = ds_domain::PROFILE_REGISTRY_VERSION;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "match", content = "pattern", rename_all = "snake_case")]
pub enum Pattern {
    PathSuffix(&'static str),
    Name(&'static str),
    Prefix(&'static str),
    Suffix(&'static str),
    Extension(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserFamily {
    DelimitedText,
    StructuredConfig,
    DeploymentConfig,
    PasswordDatabase,
    CertificateOrKey,
    KeyContainer,
    Ssh,
    OpenPgp,
    EncryptedOpaque,
    Database,
    Archive,
    GenericText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    High,
    Normal,
    Deferred,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Profile {
    pub id: &'static str,
    pub kind: CandidateKind,
    pub parser_family: ParserFamily,
    pub priority: Priority,
    pub patterns: &'static [Pattern],
}

use CandidateKind::*;
use ParserFamily::*;
use Pattern::*;
use Priority::*;

pub static PROFILES: &[Profile] = &[
    Profile {
        id: "dotenv",
        kind: ConfigurationCandidate,
        parser_family: DelimitedText,
        priority: High,
        patterns: &[Name(".env"), Prefix(".env."), Extension("env")],
    },
    Profile {
        id: "credential-config",
        kind: SecurityFileCandidate,
        parser_family: DelimitedText,
        priority: High,
        patterns: &[
            Name(".pgpass"),
            Name("pgpass.conf"),
            Name(".my.cnf"),
            Name(".netrc"),
            Name("_netrc"),
            Name(".git-credentials"),
            Name(".npmrc"),
            Name(".pypirc"),
            Name(".curlrc"),
            Name("htpasswd"),
            Name(".htpasswd"),
            Name("credentials"),
        ],
    },
    Profile {
        id: "provider-config",
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: High,
        patterns: &[
            PathSuffix(".aws/credentials"),
            PathSuffix(".aws/config"),
            PathSuffix(".docker/config.json"),
            PathSuffix(".kube/config"),
            PathSuffix(".config/gcloud/application_default_credentials.json"),
            PathSuffix(".config/gh/hosts.yml"),
            Name("application_default_credentials.json"),
            Name("kubeconfig"),
            Name("credentials.json"),
            Name("secrets.json"),
            Name("secrets.yaml"),
            Name("secrets.yml"),
        ],
    },
    Profile {
        id: "password-notes",
        kind: SecurityFileCandidate,
        parser_family: GenericText,
        priority: High,
        patterns: &[
            Name("passwords.txt"),
            Name("password.txt"),
            Name("passwords.csv"),
            Name("credentials.txt"),
            Name("credentials.csv"),
            Name("secrets.txt"),
        ],
    },
    Profile {
        id: "keepass",
        kind: PasswordVaultCandidate,
        parser_family: PasswordDatabase,
        priority: High,
        patterns: &[Extension("kdbx"), Extension("kdb")],
    },
    Profile {
        id: "ssh-config",
        kind: ConfigurationCandidate,
        parser_family: Ssh,
        priority: High,
        patterns: &[
            PathSuffix(".ssh/config"),
            Name("sshd_config"),
            Name("ssh_config"),
        ],
    },
    Profile {
        id: "ssh-public",
        kind: PublicKeyCandidate,
        parser_family: Ssh,
        priority: High,
        patterns: &[
            Name("authorized_keys"),
            Name("authorized_keys2"),
            Name("known_hosts"),
            Name("known_hosts.old"),
            Extension("pub"),
        ],
    },
    Profile {
        id: "ssh-private",
        kind: PrivateKeyCandidate,
        parser_family: Ssh,
        priority: High,
        patterns: &[
            Name("id_rsa"),
            Name("id_ed25519"),
            Name("id_ecdsa"),
            Name("id_dsa"),
            Name("id_ed25519_sk"),
            Name("id_ecdsa_sk"),
            Extension("ppk"),
        ],
    },
    Profile {
        id: "certificate",
        kind: CertificateCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        patterns: &[Extension("crt"), Extension("cer")],
    },
    Profile {
        id: "crypto-material",
        kind: CryptoMaterialCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        patterns: &[
            Extension("pem"),
            Extension("der"),
            Extension("csr"),
            Extension("req"),
            Extension("crl"),
            Extension("p7b"),
            Extension("p7c"),
        ],
    },
    Profile {
        id: "key-material",
        kind: PrivateKeyCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        patterns: &[Extension("key"), Extension("pk8"), Extension("keytab")],
    },
    Profile {
        id: "keystore",
        kind: CryptoContainerCandidate,
        parser_family: KeyContainer,
        priority: High,
        patterns: &[
            Extension("p12"),
            Extension("pfx"),
            Extension("pkcs12"),
            Extension("jks"),
            Extension("jceks"),
            Extension("keystore"),
            Extension("truststore"),
            Name("keystore"),
            Name("truststore"),
        ],
    },
    Profile {
        id: "openpgp",
        kind: EncryptedOrKeyCandidate,
        parser_family: OpenPgp,
        priority: High,
        patterns: &[
            Extension("gpg"),
            Extension("pgp"),
            Extension("asc"),
            Name("pubring.kbx"),
            Name("secring.gpg"),
        ],
    },
    Profile {
        id: "encrypted-file",
        kind: EncryptedOrKeyCandidate,
        parser_family: EncryptedOpaque,
        priority: High,
        patterns: &[
            Extension("age"),
            Extension("enc"),
            Suffix(".sops.yaml"),
            Suffix(".sops.yml"),
            Suffix(".sops.json"),
        ],
    },
    Profile {
        id: "deployment",
        kind: ConfigurationCandidate,
        parser_family: DeploymentConfig,
        priority: High,
        patterns: &[
            Name("dockerfile"),
            Prefix("dockerfile."),
            Name("compose.yml"),
            Name("compose.yaml"),
            Name("docker-compose.yml"),
            Name("docker-compose.yaml"),
            Extension("service"),
            Extension("timer"),
            Extension("socket"),
            Extension("tfvars"),
            Suffix(".tfvars.json"),
            Extension("tfstate"),
            Suffix(".tfstate.backup"),
        ],
    },
    Profile {
        id: "vpn-config",
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: High,
        patterns: &[
            Extension("ovpn"),
            Extension("mobileconfig"),
            PathSuffix("wireguard/wg0.conf"),
        ],
    },
    Profile {
        id: "structured-config",
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: Normal,
        patterns: &[
            Extension("json"),
            Extension("yaml"),
            Extension("yml"),
            Extension("toml"),
            Extension("ini"),
            Extension("conf"),
            Extension("cfg"),
            Extension("properties"),
            Extension("xml"),
            Name("config"),
        ],
    },
    Profile {
        id: "database",
        kind: DatabaseCandidate,
        parser_family: Database,
        priority: Deferred,
        patterns: &[Extension("sqlite"), Extension("sqlite3"), Extension("db")],
    },
    Profile {
        id: "archive",
        kind: ArchiveCandidate,
        parser_family: Archive,
        priority: Deferred,
        patterns: &[
            Extension("zip"),
            Extension("tar"),
            Extension("gz"),
            Extension("tgz"),
            Extension("xz"),
            Extension("bz2"),
            Extension("7z"),
            Extension("rar"),
            Extension("bak"),
        ],
    },
];

fn specificity(pattern: Pattern, path: &Path, name: &[u8]) -> Option<(u8, usize)> {
    match pattern {
        // Component boundaries, case-sensitive on Linux. Name patterns are
        // ASCII-case-insensitive, never Unicode-fold arbitrary paths.
        PathSuffix(s) if path.ends_with(Path::new(s)) => Some((5, s.len())),
        Name(s) if name == s.as_bytes() => Some((4, s.len())),
        Prefix(s) if name.starts_with(s.as_bytes()) => Some((3, s.len())),
        Suffix(s) if name.ends_with(s.as_bytes()) => Some((3, s.len())),
        Extension(s)
            if name
                .strip_suffix(s.as_bytes())
                .is_some_and(|stem| stem.ends_with(b".")) =>
        {
            Some((2, s.len()))
        }
        _ => None,
    }
}

/// Stable precedence: path suffix > exact filename > longer prefix/suffix >
/// extension. Remaining ties use registry declaration order. No fuzzy matches.
pub fn classify_path(path: &Path) -> Option<&'static Profile> {
    let name = path.file_name()?.as_encoded_bytes().to_ascii_lowercase();
    let mut best: Option<((u8, usize), &Profile)> = None;
    for profile in PROFILES {
        for &pattern in profile.patterns {
            if let Some(score) = specificity(pattern, path, &name) {
                if best.as_ref().is_none_or(|(current, _)| score > *current) {
                    best = Some((score, profile));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile(path: &str) -> Option<&'static str> {
        classify_path(Path::new(path)).map(|p| p.id)
    }
    #[test]
    fn registry_ids_are_unique_and_bounded() {
        let ids: std::collections::BTreeSet<_> = PROFILES.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), PROFILES.len());
        for id in ids {
            let profile = ds_domain::snapshot::Profile::parse(id).expect("missing storage profile");
            assert_eq!(profile.label(), id);
        }
        assert!(PROFILES
            .iter()
            .all(|p| !p.id.is_empty() && p.id.len() <= 64 && !p.patterns.is_empty()));
    }
    #[test]
    fn contextual_rules_win_over_generic_formats() {
        assert_eq!(
            profile("/synthetic/.docker/config.json"),
            Some("provider-config")
        );
        assert_eq!(profile("/synthetic/.ssh/config"), Some("ssh-config"));
        assert_eq!(
            profile("/synthetic/not.ssh/config"),
            Some("structured-config")
        );
        assert_eq!(
            profile("/synthetic/.aws/credentials"),
            Some("provider-config")
        );
        assert_eq!(profile("compose.yaml"), Some("deployment"));
        assert_eq!(profile("app.sops.yaml"), Some("encrypted-file"));
    }
    #[test]
    fn known_formats_and_generic_candidates() {
        for (path, id) in [
            (".env.local", "dotenv"),
            (".pgpass", "credential-config"),
            ("passwords.txt", "password-notes"),
            ("vault.KDBX", "keepass"),
            ("cert.PEM", "crypto-material"),
            ("server.p12", "keystore"),
            ("trusted.jks", "keystore"),
            ("id_ed25519", "ssh-private"),
            ("server.pub", "ssh-public"),
            ("keys.gpg", "openpgp"),
            ("database.sqlite", "database"),
            ("settings.json", "structured-config"),
            ("backup.tar.gz", "archive"),
        ] {
            assert_eq!(profile(path), Some(id));
        }
    }
    #[test]
    #[cfg(unix)]
    fn byte_names_keep_ascii_rules_without_lossy_conversion() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        for (name, id) in [
            (b"\xff.KDBX".as_slice(), Some("keepass")),
            (b".env.\xfe", Some("dotenv")),
            (b"\xffkdbx", None),
            (b"x.kdbx\xff", None),
        ] {
            assert_eq!(
                classify_path(Path::new(OsStr::from_bytes(name))).map(|p| p.id),
                id
            );
        }
    }
    #[test]
    fn unknown_is_not_a_negative_detection() {
        assert_eq!(profile("ordinary.txt"), None);
        assert_eq!(profile("example.kdbx.txt"), None);
        assert_eq!(profile(""), None);
    }
}
