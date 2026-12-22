//! Versioned, static, filename/path-only routing hints. No I/O.
//! An unmatched file is not a clean file. Parser labels are planned
//! capabilities, not enabled content readers or proof of a file's contents.
use ds_domain::{
    snapshot::Profile as ProfileId, CandidateKind, NETWORKMANAGER_PROFILE_VERSION,
    REVOCATION_AND_PKCS7_PROFILE_VERSION,
};
use serde::Serialize;
use std::path::Path;

pub const REGISTRY_VERSION: u32 = ds_domain::PROFILE_REGISTRY_VERSION;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "match", content = "pattern", rename_all = "snake_case")]
pub enum Pattern {
    PathSuffix(&'static str),
    ExtensionIn {
        directory: &'static str,
        extension: &'static str,
    },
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
    FormatDetection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    High,
    Normal,
    Deferred,
}

#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub id: ProfileId,
    pub kind: CandidateKind,
    pub parser_family: ParserFamily,
    pub priority: Priority,
    rules: &'static [RuleSet],
}

#[derive(Clone, Copy, Debug)]
struct RuleSet {
    introduced: u32,
    retired: Option<u32>,
    patterns: &'static [Pattern],
}

impl RuleSet {
    const fn since(introduced: u32, patterns: &'static [Pattern]) -> Self {
        Self {
            introduced,
            retired: None,
            patterns,
        }
    }

    const fn before(introduced: u32, retired: u32, patterns: &'static [Pattern]) -> Self {
        Self {
            introduced,
            retired: Some(retired),
            patterns,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registry(u32);

impl Default for Registry {
    fn default() -> Self {
        Self(ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION)
    }
}

impl Registry {
    /// Version 1 metadata is readable, but the original classifier is not run.
    pub fn from_version(version: u32) -> Option<Self> {
        (2..=REGISTRY_VERSION)
            .contains(&version)
            .then_some(Self(version))
    }

    pub fn version(self) -> u32 {
        self.0
    }

    pub(crate) fn unprofiled(self) -> Option<&'static Profile> {
        ProfileId::UnprofiledFile
            .available_in(self.0)
            .then_some(&UNPROFILED)
    }

    fn patterns(self, profile: &Profile) -> impl Iterator<Item = Pattern> {
        profile
            .rules
            .iter()
            .filter(move |rules| {
                rules.introduced <= self.0 && rules.retired.is_none_or(|retired| self.0 < retired)
            })
            .flat_map(|rules| rules.patterns.iter().copied())
    }

    pub(crate) fn contains(self, id: &str, kind: CandidateKind) -> bool {
        self.unprofiled()
            .is_some_and(|profile| profile.id.label() == id && profile.kind == kind)
            || PROFILES.iter().any(|profile| {
                profile.id.label() == id
                    && profile.kind == kind
                    && self.patterns(profile).next().is_some()
            })
    }

    pub fn describe(self) -> impl Serialize {
        let describe = |profile: &Profile, patterns| ProfileDescription {
            id: profile.id,
            kind: profile.kind,
            parser_family: profile.parser_family,
            priority: profile.priority,
            patterns,
        };
        PROFILES
            .iter()
            .filter_map(|profile| {
                let patterns: Vec<_> = self.patterns(profile).collect();
                (!patterns.is_empty()).then(|| describe(profile, patterns))
            })
            .chain(
                self.unprofiled()
                    .map(|profile| describe(profile, Vec::new())),
            )
            .collect::<Vec<_>>()
    }

    /// Path suffix > contextual extension > filename > prefix/suffix > extension.
    /// Registry declaration order breaks ties. Name rules only fold ASCII.
    pub fn classify_path(self, path: &Path) -> Option<&'static Profile> {
        let native_name = path.file_name()?.as_encoded_bytes();
        let name = native_name.to_ascii_lowercase();
        let mut best: Option<((u8, usize), &Profile)> = None;
        for profile in PROFILES {
            for pattern in self.patterns(profile) {
                if let Some(score) = specificity(pattern, path, native_name, &name) {
                    if best.as_ref().is_none_or(|(current, _)| score > *current) {
                        best = Some((score, profile));
                    }
                }
            }
        }
        best.map(|(_, p)| p)
    }
}

#[derive(Serialize)]
struct ProfileDescription {
    id: ProfileId,
    kind: CandidateKind,
    parser_family: ParserFamily,
    priority: Priority,
    patterns: Vec<Pattern>,
}

use CandidateKind::*;
use ParserFamily::*;
use Pattern::*;
use Priority::*;

static UNPROFILED: Profile = Profile {
    id: ProfileId::UnprofiledFile,
    kind: UnprofiledFile,
    parser_family: FormatDetection,
    priority: Deferred,
    rules: &[],
};

static PROFILES: &[Profile] = &[
    Profile {
        id: ProfileId::Dotenv,
        kind: ConfigurationCandidate,
        parser_family: DelimitedText,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[Name(".env"), Prefix(".env."), Extension("env")],
        )],
    },
    Profile {
        id: ProfileId::CredentialConfig,
        kind: SecurityFileCandidate,
        parser_family: DelimitedText,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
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
            ),
            RuleSet::since(
                3,
                &[
                    Name(".vault-token"),
                    PathSuffix(".gradle/gradle.properties"),
                    PathSuffix(".config/pip/pip.conf"),
                ],
            ),
        ],
    },
    Profile {
        id: ProfileId::ProviderConfig,
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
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
            ),
            RuleSet::since(
                3,
                &[
                    PathSuffix(".m2/settings.xml"),
                    PathSuffix(".config/containers/auth.json"),
                    PathSuffix(".config/helm/registry/config.json"),
                ],
            ),
            RuleSet::since(
                5,
                &[
                    PathSuffix("docker/daemon.json"),
                    ExtensionIn {
                        directory: "containers/containers.conf.d",
                        extension: "conf",
                    },
                    ExtensionIn {
                        directory: "containers/registries.conf.d",
                        extension: "conf",
                    },
                ],
            ),
        ],
    },
    Profile {
        id: ProfileId::PasswordNotes,
        kind: SecurityFileCandidate,
        parser_family: GenericText,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[
                Name("passwords.txt"),
                Name("password.txt"),
                Name("passwords.csv"),
                Name("credentials.txt"),
                Name("credentials.csv"),
                Name("secrets.txt"),
            ],
        )],
    },
    Profile {
        id: ProfileId::Keepass,
        kind: PasswordVaultCandidate,
        parser_family: PasswordDatabase,
        priority: High,
        rules: &[RuleSet::since(2, &[Extension("kdbx"), Extension("kdb")])],
    },
    Profile {
        id: ProfileId::SshConfig,
        kind: ConfigurationCandidate,
        parser_family: Ssh,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
                    PathSuffix(".ssh/config"),
                    Name("sshd_config"),
                    Name("ssh_config"),
                ],
            ),
            RuleSet::since(
                5,
                &[
                    ExtensionIn {
                        directory: "ssh/ssh_config.d",
                        extension: "conf",
                    },
                    ExtensionIn {
                        directory: "ssh/sshd_config.d",
                        extension: "conf",
                    },
                    ExtensionIn {
                        directory: ".ssh/config.d",
                        extension: "conf",
                    },
                ],
            ),
        ],
    },
    Profile {
        id: ProfileId::SshPublic,
        kind: PublicKeyCandidate,
        parser_family: Ssh,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[
                Name("authorized_keys"),
                Name("authorized_keys2"),
                Name("known_hosts"),
                Name("known_hosts.old"),
                Extension("pub"),
            ],
        )],
    },
    Profile {
        id: ProfileId::SshPrivate,
        kind: PrivateKeyCandidate,
        parser_family: Ssh,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
                    Name("id_rsa"),
                    Name("id_ed25519"),
                    Name("id_ecdsa"),
                    Name("id_dsa"),
                    Name("id_ed25519_sk"),
                    Name("id_ecdsa_sk"),
                    Extension("ppk"),
                ],
            ),
            RuleSet::since(3, &[PathSuffix(".ssh/identity")]),
        ],
    },
    Profile {
        id: ProfileId::Certificate,
        kind: CertificateCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        rules: &[RuleSet::since(2, &[Extension("crt"), Extension("cer")])],
    },
    Profile {
        id: ProfileId::X509RevocationList,
        kind: CryptoMaterialCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        rules: &[RuleSet::since(
            REVOCATION_AND_PKCS7_PROFILE_VERSION,
            &[Extension("crl")],
        )],
    },
    Profile {
        id: ProfileId::SshRevocationList,
        kind: CryptoMaterialCandidate,
        parser_family: Ssh,
        priority: High,
        rules: &[RuleSet::since(
            REVOCATION_AND_PKCS7_PROFILE_VERSION,
            &[Extension("krl")],
        )],
    },
    Profile {
        id: ProfileId::Pkcs7Bundle,
        kind: CryptoContainerCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        rules: &[RuleSet::since(
            REVOCATION_AND_PKCS7_PROFILE_VERSION,
            &[Extension("p7b"), Extension("p7c")],
        )],
    },
    Profile {
        id: ProfileId::CryptoMaterial,
        kind: CryptoMaterialCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
                    Extension("pem"),
                    Extension("der"),
                    Extension("csr"),
                    Extension("req"),
                ],
            ),
            RuleSet::before(
                2,
                REVOCATION_AND_PKCS7_PROFILE_VERSION,
                &[Extension("crl"), Extension("p7b"), Extension("p7c")],
            ),
            RuleSet::since(3, &[Extension("spki")]),
        ],
    },
    Profile {
        id: ProfileId::KeyMaterial,
        kind: PrivateKeyCandidate,
        parser_family: CertificateOrKey,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[Extension("key"), Extension("pk8"), Extension("keytab")],
        )],
    },
    Profile {
        id: ProfileId::Keystore,
        kind: CryptoContainerCandidate,
        parser_family: KeyContainer,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[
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
        )],
    },
    Profile {
        id: ProfileId::Openpgp,
        kind: EncryptedOrKeyCandidate,
        parser_family: OpenPgp,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
                    Extension("gpg"),
                    Extension("pgp"),
                    Extension("asc"),
                    Name("pubring.kbx"),
                    Name("secring.gpg"),
                ],
            ),
            RuleSet::since(
                5,
                &[ExtensionIn {
                    directory: "private-keys-v1.d",
                    extension: "key",
                }],
            ),
        ],
    },
    Profile {
        id: ProfileId::EncryptedFile,
        kind: EncryptedOrKeyCandidate,
        parser_family: EncryptedOpaque,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[
                Extension("age"),
                Extension("enc"),
                Suffix(".sops.yaml"),
                Suffix(".sops.yml"),
                Suffix(".sops.json"),
            ],
        )],
    },
    Profile {
        id: ProfileId::Deployment,
        kind: ConfigurationCandidate,
        parser_family: DeploymentConfig,
        priority: High,
        rules: &[RuleSet::since(
            2,
            &[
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
        )],
    },
    Profile {
        id: ProfileId::VpnConfig,
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: High,
        rules: &[
            RuleSet::since(
                2,
                &[
                    Extension("ovpn"),
                    Extension("mobileconfig"),
                    PathSuffix("wireguard/wg0.conf"),
                ],
            ),
            RuleSet::since(
                6,
                &[
                    ExtensionIn {
                        directory: "wireguard",
                        extension: "conf",
                    },
                    ExtensionIn {
                        directory: "openvpn",
                        extension: "conf",
                    },
                    ExtensionIn {
                        directory: "openvpn/client",
                        extension: "conf",
                    },
                    ExtensionIn {
                        directory: "openvpn/server",
                        extension: "conf",
                    },
                ],
            ),
        ],
    },
    Profile {
        id: ProfileId::NetworkManagerConnection,
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: High,
        rules: &[RuleSet::since(
            NETWORKMANAGER_PROFILE_VERSION,
            &[Extension("nmconnection")],
        )],
    },
    Profile {
        id: ProfileId::StructuredConfig,
        kind: ConfigurationCandidate,
        parser_family: StructuredConfig,
        priority: Normal,
        rules: &[
            RuleSet::since(
                2,
                &[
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
            ),
            RuleSet::since(3, &[Name(".gitconfig"), Name("ansible.cfg")]),
        ],
    },
    Profile {
        id: ProfileId::Database,
        kind: DatabaseCandidate,
        parser_family: Database,
        priority: Deferred,
        rules: &[RuleSet::since(
            2,
            &[Extension("sqlite"), Extension("sqlite3"), Extension("db")],
        )],
    },
    Profile {
        id: ProfileId::Archive,
        kind: ArchiveCandidate,
        parser_family: Archive,
        priority: Deferred,
        rules: &[RuleSet::since(
            2,
            &[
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
        )],
    },
];

fn specificity(
    pattern: Pattern,
    path: &Path,
    native_name: &[u8],
    name: &[u8],
) -> Option<(u8, usize)> {
    let has_extension = |extension: &str| {
        name.strip_suffix(extension.as_bytes())
            .is_some_and(|stem| stem.ends_with(b"."))
    };
    match pattern {
        // Component boundaries, case-sensitive on Linux. Name patterns are
        // ASCII-case-insensitive, never Unicode-fold arbitrary paths.
        PathSuffix(s)
            if s.as_bytes().rsplit(|&byte| byte == b'/').next() == Some(native_name)
                && path.ends_with(Path::new(s)) =>
        {
            Some((6, s.len()))
        }
        ExtensionIn {
            directory,
            extension,
        } if has_extension(extension)
            && path
                .parent()
                .is_some_and(|parent| parent.ends_with(Path::new(directory))) =>
        {
            Some((5, directory.len()))
        }
        Name(s) if name == s.as_bytes() => Some((4, s.len())),
        Prefix(s) if name.starts_with(s.as_bytes()) => Some((3, s.len())),
        Suffix(s) if name.ends_with(s.as_bytes()) => Some((3, s.len())),
        Extension(s) if has_extension(s) => Some((2, s.len())),
        _ => None,
    }
}

pub fn classify_path(path: &Path) -> Option<&'static Profile> {
    Registry::default().classify_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile(path: &str) -> Option<&'static str> {
        classify_path(Path::new(path)).map(|p| p.id.label())
    }
    #[test]
    fn registry_ids_are_unique_and_bounded() {
        let ids: std::collections::BTreeSet<_> = PROFILES.iter().map(|p| p.id.label()).collect();
        assert_eq!(ids.len(), PROFILES.len());
        for id in ids {
            let profile = ds_domain::snapshot::Profile::parse(id).expect("missing storage profile");
            assert_eq!(profile.label(), id);
        }
        for profile in PROFILES {
            assert!(!profile.rules.is_empty() && profile.id.label().len() <= 64);
            assert!(profile.rules.iter().all(|rules| {
                !rules.patterns.is_empty() && Registry::from_version(rules.introduced).is_some()
            }));
        }
        for version in 2..=REGISTRY_VERSION {
            let registry = Registry::from_version(version).unwrap();
            let mut active = std::collections::HashSet::new();
            for profile in PROFILES {
                for pattern in registry.patterns(profile) {
                    assert!(active.insert(pattern), "{version}: {pattern:?}");
                    if let PathSuffix(path)
                    | ExtensionIn {
                        directory: path, ..
                    } = pattern
                    {
                        assert!(path.split('/').all(|part| !matches!(part, "" | "." | "..")));
                    }
                }
            }
        }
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
    fn contextual_extensions_preserve_earlier_rules_and_match_direct_children() {
        let earlier = Registry::from_version(4).unwrap();
        for (path, old, current) in [
            (
                "/synthetic/ssh/ssh_config.d/01.CONF",
                "structured-config",
                "ssh-config",
            ),
            (
                "/synthetic/.ssh/config.d/custom.conf",
                "structured-config",
                "ssh-config",
            ),
            (
                "/synthetic/ssh/sshd_config.d/pgpass.conf",
                "credential-config",
                "ssh-config",
            ),
            (
                "/synthetic/not-ssh/ssh_config.d/01.conf",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/ssh/SSH_CONFIG.D/01.conf",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/ssh/ssh_config.d/nested/01.conf",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/ssh/ssh_config.d/01.toml",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/containers/registries.conf.d/local.conf",
                "structured-config",
                "provider-config",
            ),
            (
                "/synthetic/containers/containers.conf.d/local.conf",
                "structured-config",
                "provider-config",
            ),
            (
                "/synthetic/docker/daemon.json",
                "structured-config",
                "provider-config",
            ),
            (
                "/synthetic/private-keys-v1.d/01234567.key",
                "key-material",
                "openpgp",
            ),
            (
                "/synthetic/private-keys-v1.d/nested/01234567.key",
                "key-material",
                "key-material",
            ),
        ] {
            assert_eq!(
                earlier.classify_path(Path::new(path)).unwrap().id.label(),
                old,
                "{path}"
            );
            assert_eq!(profile(path), Some(current), "{path}");
        }
        assert_eq!(profile("/synthetic/ssh/sshd_config.d/fragmentconf"), None);
        assert_eq!(
            profile("/synthetic/ssh/sshd_config.d/fragment.conf.copy"),
            None
        );
    }
    #[test]
    fn new_paths_keep_component_boundaries_and_legacy_results() {
        let legacy = Registry::from_version(2).unwrap();
        for (path, old, current) in [
            (
                "/synthetic/.m2/settings.xml",
                Some("structured-config"),
                Some("provider-config"),
            ),
            (
                "/synthetic/not.m2/settings.xml",
                Some("structured-config"),
                Some("structured-config"),
            ),
            (
                "/synthetic/.M2/settings.xml",
                Some("structured-config"),
                Some("structured-config"),
            ),
            (
                "/synthetic/.config/containers/auth.json",
                Some("structured-config"),
                Some("provider-config"),
            ),
            ("/synthetic/.ssh/identity", None, Some("ssh-private")),
            ("/synthetic/.VAULT-TOKEN", None, Some("credential-config")),
            ("/synthetic/spki.bin", None, None),
        ] {
            assert_eq!(
                legacy.classify_path(Path::new(path)).map(|p| p.id.label()),
                old
            );
            assert_eq!(profile(path), current);
        }
    }

    #[test]
    fn vpn_context_requires_an_exact_parent_and_preserves_earlier_versions() {
        let earlier = Registry::from_version(5).unwrap();
        for (path, old, current) in [
            (
                "/synthetic/wireguard/home-office.CONF",
                "structured-config",
                "vpn-config",
            ),
            ("/synthetic/wireguard/wg0.conf", "vpn-config", "vpn-config"),
            (
                "/synthetic/openvpn/default.conf",
                "structured-config",
                "vpn-config",
            ),
            (
                "/synthetic/openvpn/client/work.conf",
                "structured-config",
                "vpn-config",
            ),
            (
                "/synthetic/openvpn/server/public.conf",
                "structured-config",
                "vpn-config",
            ),
            (
                "/synthetic/am-openvpn/server/public.conf",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/openvpn/client/nested/work.conf",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/OpenVPN/server/public.conf",
                "structured-config",
                "structured-config",
            ),
            (
                "/synthetic/openvpn/server/material.key",
                "key-material",
                "key-material",
            ),
            ("/synthetic/other/profile.OVPN", "vpn-config", "vpn-config"),
        ] {
            assert_eq!(
                earlier.classify_path(Path::new(path)).unwrap().id.label(),
                old,
                "{path}"
            );
            assert_eq!(profile(path), Some(current), "{path}");
        }
        assert_eq!(
            profile("/synthetic/openvpn/client/office.conf.bak"),
            Some("archive")
        );
        assert_eq!(profile("/synthetic/wireguard/officeconf"), None);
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
            (b"/synthetic/ssh/ssh_config.d/\xff.CoNf", Some("ssh-config")),
            (
                b"/synthetic/ssh/ssh_config.d\xff/\xfe.conf",
                Some("structured-config"),
            ),
        ] {
            assert_eq!(
                classify_path(Path::new(OsStr::from_bytes(name))).map(|p| p.id.label()),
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
