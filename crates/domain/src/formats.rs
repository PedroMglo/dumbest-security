//! Closed labels shared by the format worker and metadata query consumers.
pub mod comparison;
pub mod credential_coverage;
pub mod lineage;
pub mod occurrence_review;
pub mod openpgp;
pub mod reconciliation;
pub mod registry_auth;
pub mod sops_providers;
pub mod terraform_resources;

use crate::{
    graph::{
        timestamp, validate, Coverage, Graph, GraphError, Method, Node, Observation, ScanRun,
        SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::{Profile, DOMAIN},
    wire::record,
    RunId, PROFILE_REGISTRY_VERSION,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sops_providers::{Provider as SopsProvider, Providers as SopsProviders};
use std::ops::BitOrAssign;
use terraform_resources::TerraformResources;

const FIRST_SUPPORTED_RULE_VERSION: u32 = 5;
const OPENPGP_RULE_VERSION: u32 = 6;
const FIELD_VALUE_RULE_VERSION: u32 = 7;
const PASSWORD_FILE_RULE_VERSION: u32 = 8;
const SSH_TEXT_RULE_VERSION: u32 = 9;
const PREFIX_RULE_VERSION: u32 = 10;
const TREE_WINDOW_RULE_VERSION: u32 = 11;
const DER_FORMAT_RULE_VERSION: u32 = 12;
const CREDENTIAL_PATTERN_RULE_VERSION: u32 = 13;
const ENCRYPTED_PKCS8_RULE_VERSION: u32 = 14;
const PKCS12_RULE_VERSION: u32 = 15;
const DOCUMENT_LIMIT_RULE_VERSION: u32 = 16;
const SSH_HOSTS_RULE_VERSION: u32 = 17;
const REGISTRY_AUTH_RULE_VERSION: u32 = 18;
const SYSTEMD_SERVICE_RULE_VERSION: u32 = 19;
const SYSTEMD_ENVIRONMENT_FILE_RULE_VERSION: u32 = 20;
const COMPOSE_MANIFEST_RULE_VERSION: u32 = 21;
const DOCKERFILE_RULE_VERSION: u32 = 22;
const URI_USERINFO_RULE_VERSION: u32 = 23;
const KUBECONFIG_RULE_VERSION: u32 = 25;
const NPM_REGISTRY_AUTH_RULE_VERSION: u32 = 26;
const MAVEN_SETTINGS_RULE_VERSION: u32 = 27;
const PYTHON_PACKAGE_REGISTRY_RULE_VERSION: u32 = 28;
const JKS_RULE_VERSION: u32 = 29;
const JAVA_TLS_ARGUMENTS_RULE_VERSION: u32 = 30;
const SSH_CLIENT_CONFIG_RULE_VERSION: u32 = 31;
const SSH_CERTIFICATE_RULE_VERSION: u32 = 32;
const AWS_SHARED_PROFILE_RULE_VERSION: u32 = 33;
const GNUPG_CONFIG_RULE_VERSION: u32 = 34;
const GRADLE_PROPERTIES_RULE_VERSION: u32 = 35;
const CARGO_REGISTRY_CREDENTIALS_RULE_VERSION: u32 = 36;
const HTPASSWD_RULE_VERSION: u32 = 37;
const APACHE_AUTH_CONFIG_RULE_VERSION: u32 = 38;
const POSTGRES_TLS_CONFIG_RULE_VERSION: u32 = 39;
const POSTGRES_SERVICE_RULE_VERSION: u32 = 40;
const X509_CRL_RULE_VERSION: u32 = 41;
const GOOGLE_CREDENTIALS_RULE_VERSION: u32 = 42;
const GOOGLE_EXTERNAL_ACCOUNT_RULE_VERSION: u32 = 43;
const APACHE_TLS_CONFIG_RULE_VERSION: u32 = 44;
const AGE_ENVELOPE_RULE_VERSION: u32 = 45;
const NGINX_TLS_CONFIG_RULE_VERSION: u32 = 46;
const CERTIFICATE_REQUEST_PEM_RULE_VERSION: u32 = 47;
const CERTIFICATE_AND_KEY_PEM_RULE_VERSION: u32 = 48;
const MIXED_CERTIFICATE_AND_KEY_PEM_RULE_VERSION: u32 = 49;
const HTTP_CREDENTIAL_URL_LIST_RULE_VERSION: u32 = 50;
const GIT_CREDENTIAL_CONFIG_RULE_VERSION: u32 = 51;
const ANSIBLE_VAULT_RULE_VERSION: u32 = 52;
const ENCRYPTED_CONTENT_COVERAGE_RULE_VERSION: u32 = 53;
const ANSIBLE_VAULT_CONFIG_RULE_VERSION: u32 = 54;
const SOPS_DOCUMENT_RULE_VERSION: u32 = 55;
const SOPS_PROVIDER_RULE_VERSION: u32 = 56;
const OPENSSH_PRIVATE_KEY_RULE_VERSION: u32 = 57;
const KUBERNETES_MANIFEST_RULE_VERSION: u32 = 58;
const XML_DOCUMENT_RULE_VERSION: u32 = 59;
const XML_CONNECTION_STRING_RULE_VERSION: u32 = 60;
const JAVA_PROPERTIES_RULE_VERSION: u32 = 61;
const JAVA_TLS_PROPERTIES_RULE_VERSION: u32 = 62;
const GIT_INLINE_CREDENTIAL_RULE_VERSION: u32 = 63;
const TERRAFORM_STATE_RULE_VERSION: u32 = 64;
const EXTENDED_TERRAFORM_STATE_RULE_VERSION: u32 = 65;
const TERRAFORM_RESOURCE_POSITIONS_RULE_VERSION: u32 = 67;
const NGINX_PROXY_TLS_RULE_VERSION: u32 = 68;
const APACHE_PROXY_TLS_RULE_VERSION: u32 = 69;
const X509_CRL_BUNDLE_RULE_VERSION: u32 = 70;
const ANSIBLE_VAULT_YAML_RULE_VERSION: u32 = 72;
const DOCKER_CFG_RULE_VERSION: u32 = 74;
const NGINX_SESSION_TICKET_KEY_RULE_VERSION: u32 = 75;
const WIREGUARD_CONFIG_RULE_VERSION: u32 = 76;
const OPENVPN_CONFIG_RULE_VERSION: u32 = 77;
const NETWORKMANAGER_KEYFILE_RULE_VERSION: u32 = 78;
const PKCS7_CERTIFICATE_BUNDLE_RULE_VERSION: u32 = 79;
const OPENSSL_TRUSTED_CERTIFICATE_RULE_VERSION: u32 = 80;
const SSH_SERVER_CONFIG_RULE_VERSION: u32 = 81;
const SSH_SERVER_KEY_POLICY_RULE_VERSION: u32 = 82;
const REGISTRY_AUTH_DETAILS_RULE_VERSION: u32 = 83;
pub const RULE_VERSION: u32 = REGISTRY_AUTH_DETAILS_RULE_VERSION;
pub const MAX_SAMPLES: usize = 64;
pub const MAX_SNAPSHOT_BYTES: usize = 4096;
pub const MAX_FORMAT_INPUT_BYTES: usize = 8192;
pub const MAX_SSH_KRL_LINEAGE_BYTES: usize = 1024 * 1024;
pub const MAX_TERRAFORM_STATE_BYTES: usize = 1024 * 1024;
pub const MAX_TERRAFORM_STATE_BATCH: usize = 4;
pub const MAX_APACHE_TLS_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_POSTGRES_TLS_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_NGINX_TLS_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_OPENVPN_CONFIG_BYTES: usize = 64 * 1024;
pub const FORMAT_PAGE_SIZE: usize = 100;
const DEFAULT_TREE_ENTRIES: u16 = 256;
const MAX_TREE_ENTRIES: u16 = 1024;
const SOURCE: &str = "source.formats";
const RUN: &str = "run.formats";

/// A dedicated lineage reader may use a larger limit for its configuration alone.
pub fn lineage_file_limit(config_limit: usize, position: usize) -> usize {
    if position == 0 {
        config_limit
    } else {
        MAX_FORMAT_INPUT_BYTES
    }
}

macro_rules! formats {
    ($($kind:ident => $label:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Format {
            $($kind),+
        }

        impl Format {
            pub fn label(self) -> &'static str {
                match self { $(Self::$kind => $label),+ }
            }

            fn from_label(label: &str) -> Option<Self> {
                match label {
                    $($label => Some(Self::$kind),)+
                    _ => None,
                }
            }
        }
    };
}

formats! {
    KdbxHeader => "kdbx-header",
    SqliteHeader => "sqlite-header",
    ZipHeader => "zip-header",
    GzipHeader => "gzip-header",
    AgeHeader => "age-header",
    AgeArmor => "age-armor",
    AnsibleVaultEnvelope => "ansible-vault-envelope",
    AnsibleVaultYaml => "ansible-vault-yaml",
    AnsibleVaultConfig => "ansible-vault-config",
    SopsDocument => "sops-document",
    CertificateArmor => "certificate-armor",
    PrivateKeyArmor => "private-key-armor",
    OpensshPrivateKey => "openssh-private-key",
    OpensshEncryptedPrivateKey => "openssh-encrypted-private-key",
    CertificateDer => "certificate-der",
    CertificatePem => "certificate-pem",
    X509CrlDer => "x509-crl-der",
    X509CrlPem => "x509-crl-pem",
    X509CrlBundlePem => "x509-crl-bundle-pem",
    X509CrlArmor => "x509-crl-armor",
    CertificateRequestDer => "certificate-request-der",
    CertificateRequestPem => "certificate-request-pem",
    CertificateRequestArmor => "certificate-request-armor",
    SpkiPublicKeyDer => "spki-public-key-der",
    Pkcs8PrivateKeyDer => "pkcs8-private-key-der",
    Pkcs8PrivateKeyPem => "pkcs8-private-key-pem",
    EncryptedPkcs8Der => "encrypted-pkcs8-der",
    EncryptedPkcs8Pem => "encrypted-pkcs8-pem",
    CertificateWithPkcs8KeyPem => "certificate-with-pkcs8-key-pem",
    CertificateWithEncryptedPkcs8KeyPem => "certificate-with-encrypted-pkcs8-key-pem",
    Pkcs12Der => "pkcs12-der",
    Pkcs7CertificateBundleDer => "pkcs7-certificate-bundle-der",
    Pkcs7CertificateBundlePem => "pkcs7-certificate-bundle-pem",
    Pkcs7Armor => "pkcs7-armor",
    OpensslTrustedCertificatePem => "openssl-trusted-certificate-pem",
    OpensslTrustedCertificateArmor => "openssl-trusted-certificate-armor",
    JksKeystore => "jks-keystore",
    JavaTlsArguments => "java-tls-arguments",
    JavaTlsProperties => "java-tls-properties",
    OpenPgpArmor => "openpgp-armor",
    OpenPgpSecretKeyArmor => "openpgp-secret-key-armor",
    OpenPgpPublicKeyHeader => "openpgp-public-key-header",
    OpenPgpSecretKeyHeader => "openpgp-secret-key-header",
    GnuPgKeyboxHeader => "gnupg-keybox-header",
    GnuPgConfig => "gnupg-config",
    GnuPgAgentConfig => "gnupg-agent-config",
    SshPublicKeys => "ssh-public-keys",
    SshAuthorizedKeys => "ssh-authorized-keys",
    SshKnownHosts => "ssh-known-hosts",
    SshClientConfig => "ssh-client-config",
    SshServerConfig => "ssh-server-config",
    SshKrlHeader => "ssh-krl-header",
    SshCertificates => "ssh-certificates",
    JsonObject => "json-object",
    TerraformStateJson => "terraform-state-json",
    RegistryAuthJson => "registry-auth-json",
    DockerCfgJson => "dockercfg-json",
    GoogleCredentialsJson => "google-credentials-json",
    GoogleExternalAccountJson => "google-external-account-json",
    AwsSharedProfile => "aws-shared-profile",
    NpmRegistryAuth => "npm-registry-auth",
    MavenSettings => "maven-settings",
    XmlDocument => "xml-document",
    GradleProperties => "gradle-properties",
    JavaProperties => "java-properties",
    CargoRegistryCredentials => "cargo-registry-credentials",
    Pypirc => "pypirc",
    PipIndexConfig => "pip-index-config",
    JsonArray => "json-array",
    Yaml => "yaml",
    ComposeManifest => "compose-manifest",
    KubernetesManifest => "kubernetes-manifest",
    Kubeconfig => "kubeconfig",
    Dockerfile => "dockerfile",
    Toml => "toml",
    Ini => "ini",
    SystemdService => "systemd-service",
    SystemdEnvironmentFile => "systemd-environment-file",
    AssignmentText => "assignment-text",
    Pgpass => "pgpass",
    Netrc => "netrc",
    HttpCredentialUrlList => "http-credential-url-list",
    GitCredentialConfig => "git-credential-config",
    Htpasswd => "htpasswd",
    ApacheAuthConfig => "apache-auth-config",
    ApacheTlsConfig => "apache-tls-config",
    NginxTlsConfig => "nginx-tls-config",
    PostgresTlsConfig => "postgres-tls-config",
    PostgresServiceConfig => "postgres-service-config",
    WireguardConfig => "wireguard-config",
    OpenVpnConfig => "openvpn-config",
    NetworkManagerKeyfile => "networkmanager-keyfile",
    OtherText => "other-text",
    Opaque => "opaque",
    UnrecognizedHeader => "unrecognized-header",
    Malformed => "malformed",
    DocumentLimit => "document-limit",
    Limit => "limit",
}

impl Format {
    fn available_since(self) -> u32 {
        match self {
            Self::Dockerfile => DOCKERFILE_RULE_VERSION,
            Self::ComposeManifest => COMPOSE_MANIFEST_RULE_VERSION,
            Self::KubernetesManifest => KUBERNETES_MANIFEST_RULE_VERSION,
            Self::Kubeconfig => KUBECONFIG_RULE_VERSION,
            Self::TerraformStateJson => TERRAFORM_STATE_RULE_VERSION,
            Self::SystemdEnvironmentFile => SYSTEMD_ENVIRONMENT_FILE_RULE_VERSION,
            Self::SystemdService => SYSTEMD_SERVICE_RULE_VERSION,
            Self::RegistryAuthJson => REGISTRY_AUTH_RULE_VERSION,
            Self::DockerCfgJson => DOCKER_CFG_RULE_VERSION,
            Self::GoogleCredentialsJson => GOOGLE_CREDENTIALS_RULE_VERSION,
            Self::GoogleExternalAccountJson => GOOGLE_EXTERNAL_ACCOUNT_RULE_VERSION,
            Self::AwsSharedProfile => AWS_SHARED_PROFILE_RULE_VERSION,
            Self::GnuPgConfig | Self::GnuPgAgentConfig => GNUPG_CONFIG_RULE_VERSION,
            Self::NpmRegistryAuth => NPM_REGISTRY_AUTH_RULE_VERSION,
            Self::MavenSettings => MAVEN_SETTINGS_RULE_VERSION,
            Self::XmlDocument => XML_DOCUMENT_RULE_VERSION,
            Self::GradleProperties => GRADLE_PROPERTIES_RULE_VERSION,
            Self::JavaProperties => JAVA_PROPERTIES_RULE_VERSION,
            Self::CargoRegistryCredentials => CARGO_REGISTRY_CREDENTIALS_RULE_VERSION,
            Self::Htpasswd => HTPASSWD_RULE_VERSION,
            Self::ApacheAuthConfig => APACHE_AUTH_CONFIG_RULE_VERSION,
            Self::ApacheTlsConfig => APACHE_TLS_CONFIG_RULE_VERSION,
            Self::NginxTlsConfig => NGINX_TLS_CONFIG_RULE_VERSION,
            Self::CertificateRequestPem | Self::CertificateRequestArmor => {
                CERTIFICATE_REQUEST_PEM_RULE_VERSION
            }
            Self::CertificatePem | Self::Pkcs8PrivateKeyPem | Self::EncryptedPkcs8Pem => {
                CERTIFICATE_AND_KEY_PEM_RULE_VERSION
            }
            Self::CertificateWithPkcs8KeyPem | Self::CertificateWithEncryptedPkcs8KeyPem => {
                MIXED_CERTIFICATE_AND_KEY_PEM_RULE_VERSION
            }
            Self::AgeHeader | Self::AgeArmor => AGE_ENVELOPE_RULE_VERSION,
            Self::AnsibleVaultEnvelope => ANSIBLE_VAULT_RULE_VERSION,
            Self::AnsibleVaultYaml => ANSIBLE_VAULT_YAML_RULE_VERSION,
            Self::AnsibleVaultConfig => ANSIBLE_VAULT_CONFIG_RULE_VERSION,
            Self::SopsDocument => SOPS_DOCUMENT_RULE_VERSION,
            Self::PostgresTlsConfig => POSTGRES_TLS_CONFIG_RULE_VERSION,
            Self::PostgresServiceConfig => POSTGRES_SERVICE_RULE_VERSION,
            Self::WireguardConfig => WIREGUARD_CONFIG_RULE_VERSION,
            Self::OpenVpnConfig => OPENVPN_CONFIG_RULE_VERSION,
            Self::NetworkManagerKeyfile => NETWORKMANAGER_KEYFILE_RULE_VERSION,
            Self::X509CrlDer | Self::X509CrlPem | Self::X509CrlArmor => X509_CRL_RULE_VERSION,
            Self::X509CrlBundlePem => X509_CRL_BUNDLE_RULE_VERSION,
            Self::Pypirc | Self::PipIndexConfig => PYTHON_PACKAGE_REGISTRY_RULE_VERSION,
            Self::SshKnownHosts => SSH_HOSTS_RULE_VERSION,
            Self::SshClientConfig => SSH_CLIENT_CONFIG_RULE_VERSION,
            Self::SshServerConfig => SSH_SERVER_CONFIG_RULE_VERSION,
            Self::SshKrlHeader => SSH_SERVER_KEY_POLICY_RULE_VERSION,
            Self::SshCertificates => SSH_CERTIFICATE_RULE_VERSION,
            Self::OpensshPrivateKey | Self::OpensshEncryptedPrivateKey => {
                OPENSSH_PRIVATE_KEY_RULE_VERSION
            }
            Self::DocumentLimit => DOCUMENT_LIMIT_RULE_VERSION,
            Self::JksKeystore => JKS_RULE_VERSION,
            Self::JavaTlsArguments => JAVA_TLS_ARGUMENTS_RULE_VERSION,
            Self::JavaTlsProperties => JAVA_TLS_PROPERTIES_RULE_VERSION,
            Self::Pkcs12Der => PKCS12_RULE_VERSION,
            Self::Pkcs7CertificateBundleDer
            | Self::Pkcs7CertificateBundlePem
            | Self::Pkcs7Armor => PKCS7_CERTIFICATE_BUNDLE_RULE_VERSION,
            Self::OpensslTrustedCertificatePem | Self::OpensslTrustedCertificateArmor => {
                OPENSSL_TRUSTED_CERTIFICATE_RULE_VERSION
            }
            Self::EncryptedPkcs8Der => ENCRYPTED_PKCS8_RULE_VERSION,
            Self::CertificateDer
            | Self::CertificateRequestDer
            | Self::SpkiPublicKeyDer
            | Self::Pkcs8PrivateKeyDer => DER_FORMAT_RULE_VERSION,
            Self::UnrecognizedHeader => PREFIX_RULE_VERSION,
            Self::SshPublicKeys | Self::SshAuthorizedKeys => SSH_TEXT_RULE_VERSION,
            Self::Pgpass | Self::Netrc => PASSWORD_FILE_RULE_VERSION,
            Self::HttpCredentialUrlList => HTTP_CREDENTIAL_URL_LIST_RULE_VERSION,
            Self::GitCredentialConfig => GIT_CREDENTIAL_CONFIG_RULE_VERSION,
            Self::OpenPgpSecretKeyArmor
            | Self::OpenPgpPublicKeyHeader
            | Self::OpenPgpSecretKeyHeader
            | Self::GnuPgKeyboxHeader => OPENPGP_RULE_VERSION,
            _ => FIRST_SUPPORTED_RULE_VERSION,
        }
    }

    fn pem_components(self) -> impl Iterator<Item = Self> {
        let components: &[Self] = match self {
            Self::CertificateWithPkcs8KeyPem => &[Self::CertificatePem, Self::Pkcs8PrivateKeyPem],
            Self::CertificateWithEncryptedPkcs8KeyPem => {
                &[Self::CertificatePem, Self::EncryptedPkcs8Pem]
            }
            _ => &[],
        };
        components.iter().copied()
    }

    fn prefix_format(self) -> bool {
        matches!(
            self,
            Self::KdbxHeader
                | Self::SqliteHeader
                | Self::ZipHeader
                | Self::GzipHeader
                | Self::AgeHeader
                | Self::AgeArmor
                | Self::AnsibleVaultEnvelope
                | Self::CertificateArmor
                | Self::Pkcs7Armor
                | Self::OpensslTrustedCertificateArmor
                | Self::CertificateRequestArmor
                | Self::X509CrlArmor
                | Self::PrivateKeyArmor
                | Self::OpenPgpArmor
                | Self::OpenPgpSecretKeyArmor
                | Self::OpenPgpPublicKeyHeader
                | Self::OpenPgpSecretKeyHeader
                | Self::GnuPgKeyboxHeader
                | Self::SshKrlHeader
                | Self::UnrecognizedHeader
        )
    }

    fn text_format(self) -> bool {
        matches!(
            self,
            Self::JsonObject
                | Self::TerraformStateJson
                | Self::RegistryAuthJson
                | Self::DockerCfgJson
                | Self::GoogleCredentialsJson
                | Self::GoogleExternalAccountJson
                | Self::AwsSharedProfile
                | Self::NpmRegistryAuth
                | Self::MavenSettings
                | Self::XmlDocument
                | Self::GradleProperties
                | Self::JavaProperties
                | Self::CargoRegistryCredentials
                | Self::JavaTlsArguments
                | Self::JavaTlsProperties
                | Self::SshClientConfig
                | Self::SshServerConfig
                | Self::GnuPgConfig
                | Self::GnuPgAgentConfig
                | Self::Pypirc
                | Self::PipIndexConfig
                | Self::JsonArray
                | Self::Yaml
                | Self::AnsibleVaultYaml
                | Self::SopsDocument
                | Self::ComposeManifest
                | Self::KubernetesManifest
                | Self::Kubeconfig
                | Self::Dockerfile
                | Self::Toml
                | Self::Ini
                | Self::SystemdService
                | Self::SystemdEnvironmentFile
                | Self::AssignmentText
                | Self::Pgpass
                | Self::Netrc
                | Self::HttpCredentialUrlList
                | Self::GitCredentialConfig
                | Self::AnsibleVaultConfig
                | Self::Htpasswd
                | Self::ApacheAuthConfig
                | Self::ApacheTlsConfig
                | Self::NginxTlsConfig
                | Self::PostgresTlsConfig
                | Self::PostgresServiceConfig
                | Self::WireguardConfig
                | Self::OpenVpnConfig
                | Self::NetworkManagerKeyfile
                | Self::OtherText
                | Self::Malformed
                | Self::DocumentLimit
        )
    }

    fn valid_whole_sample(self, version: u32, hint: bool) -> bool {
        self != Self::Limit
            && self != Self::UnrecognizedHeader
            && self != Self::X509CrlArmor
            && self != Self::CertificateRequestArmor
            && self.available_since() <= version
            && (!hint || self.supports_field_hints())
    }

    fn supports_field_hints(self) -> bool {
        matches!(
            self,
            Self::JsonObject
                | Self::TerraformStateJson
                | Self::RegistryAuthJson
                | Self::DockerCfgJson
                | Self::GoogleCredentialsJson
                | Self::GoogleExternalAccountJson
                | Self::AwsSharedProfile
                | Self::NpmRegistryAuth
                | Self::MavenSettings
                | Self::XmlDocument
                | Self::GradleProperties
                | Self::JavaProperties
                | Self::JavaTlsProperties
                | Self::CargoRegistryCredentials
                | Self::SshClientConfig
                | Self::SshServerConfig
                | Self::GnuPgConfig
                | Self::GnuPgAgentConfig
                | Self::Pypirc
                | Self::PipIndexConfig
                | Self::JsonArray
                | Self::Yaml
                | Self::AnsibleVaultYaml
                | Self::SopsDocument
                | Self::ComposeManifest
                | Self::KubernetesManifest
                | Self::Kubeconfig
                | Self::Dockerfile
                | Self::Toml
                | Self::Ini
                | Self::SystemdService
                | Self::SystemdEnvironmentFile
                | Self::AssignmentText
                | Self::Pgpass
                | Self::Netrc
                | Self::HttpCredentialUrlList
                | Self::GitCredentialConfig
                | Self::AnsibleVaultConfig
                | Self::Htpasswd
                | Self::ApacheAuthConfig
                | Self::ApacheTlsConfig
                | Self::NginxTlsConfig
                | Self::PostgresTlsConfig
                | Self::PostgresServiceConfig
                | Self::WireguardConfig
                | Self::OpenVpnConfig
                | Self::NetworkManagerKeyfile
        )
    }

    fn supports_value_kind(self, kind: CredentialValueKind, rule_version: u32) -> bool {
        match self {
            Self::Htpasswd => kind == CredentialValueKind::Unclassified,
            Self::AnsibleVaultConfig => matches!(
                kind,
                CredentialValueKind::Empty | CredentialValueKind::Reference
            ),
            Self::GitCredentialConfig => {
                kind == CredentialValueKind::Reference
                    || rule_version >= GIT_INLINE_CREDENTIAL_RULE_VERSION
            }
            Self::SshClientConfig
            | Self::SshServerConfig
            | Self::GnuPgAgentConfig
            | Self::ApacheAuthConfig
            | Self::ApacheTlsConfig
            | Self::NginxTlsConfig
            | Self::PostgresTlsConfig => kind == CredentialValueKind::Reference,
            Self::GnuPgConfig => matches!(
                kind,
                CredentialValueKind::Empty
                    | CredentialValueKind::Literal
                    | CredentialValueKind::Reference
            ),
            Self::Pgpass
            | Self::Netrc
            | Self::HttpCredentialUrlList
            | Self::GoogleCredentialsJson
            | Self::SystemdEnvironmentFile
            | Self::CargoRegistryCredentials => matches!(
                kind,
                CredentialValueKind::Empty | CredentialValueKind::Literal
            ),
            Self::PostgresServiceConfig | Self::KubernetesManifest => matches!(
                kind,
                CredentialValueKind::Empty
                    | CredentialValueKind::Literal
                    | CredentialValueKind::Reference
            ),
            _ => true,
        }
    }
}

fn supported_rule_version(version: u32) -> bool {
    (FIRST_SUPPORTED_RULE_VERSION..=RULE_VERSION).contains(&version)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CredentialValueKind {
    Empty = 1,
    Reference = 2,
    Literal = 4,
    Unclassified = 8,
}

impl CredentialValueKind {
    const ALL: [Self; 4] = [
        Self::Empty,
        Self::Reference,
        Self::Literal,
        Self::Unclassified,
    ];

    fn rule(self) -> &'static str {
        match self {
            Self::Empty => "credential-value-empty",
            Self::Reference => "credential-value-reference",
            Self::Literal => "credential-value-literal",
            Self::Unclassified => "credential-value-unclassified",
        }
    }

    fn bit(self) -> u8 {
        self as u8
    }
}

/// A compact set of closed labels, with a fixed bit assignment in the snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct CredentialValueKinds(u8);

impl CredentialValueKinds {
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = CredentialValueKind> {
        CredentialValueKind::ALL
            .into_iter()
            .filter(move |kind| self.0 & kind.bit() != 0)
    }

    fn matches_sample(self, format: Format, field_hint: bool, rule_version: u32) -> bool {
        self.is_empty() != field_hint
            && (!matches!(
                format,
                Format::Pgpass
                    | Format::HttpCredentialUrlList
                    | Format::DockerCfgJson
                    | Format::GoogleCredentialsJson
                    | Format::CargoRegistryCredentials
                    | Format::Htpasswd
                    | Format::ApacheAuthConfig
                    | Format::ApacheTlsConfig
                    | Format::NginxTlsConfig
                    | Format::PostgresTlsConfig
            ) || field_hint)
            && (format != Format::DockerCfgJson
                || self
                    .iter()
                    .any(|kind| kind != CredentialValueKind::Reference))
            && (format != Format::GoogleExternalAccountJson
                || self
                    .iter()
                    .any(|kind| kind == CredentialValueKind::Reference))
            && self
                .iter()
                .all(|kind| format.supports_value_kind(kind, rule_version))
    }
}

impl BitOrAssign for CredentialValueKinds {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl From<CredentialValueKind> for CredentialValueKinds {
    fn from(kind: CredentialValueKind) -> Self {
        Self(kind.bit())
    }
}

impl From<CredentialValueKinds> for u8 {
    fn from(kinds: CredentialValueKinds) -> Self {
        kinds.0
    }
}

impl TryFrom<u8> for CredentialValueKinds {
    type Error = &'static str;

    fn try_from(mask: u8) -> Result<Self, Self::Error> {
        if mask > 15 {
            return Err("unknown credential value kind");
        }
        Ok(Self(mask))
    }
}

/// A textual credential shape. This evidence carries no value or validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CredentialPattern {
    HttpBasic = 1,
    HttpBearer = 2,
    CompactJwt = 4,
    UriUserPassword = 8,
    WireguardPrivateKey = 16,
    WireguardPresharedKey = 32,
}

impl CredentialPattern {
    const ALL: [Self; 6] = [
        Self::HttpBasic,
        Self::HttpBearer,
        Self::CompactJwt,
        Self::UriUserPassword,
        Self::WireguardPrivateKey,
        Self::WireguardPresharedKey,
    ];

    fn rule(self) -> &'static str {
        match self {
            Self::HttpBasic => "credential-pattern-http-basic",
            Self::HttpBearer => "credential-pattern-http-bearer",
            Self::CompactJwt => "credential-pattern-compact-jwt",
            Self::UriUserPassword => "credential-pattern-uri-user-password",
            Self::WireguardPrivateKey => "credential-pattern-wireguard-private-key",
            Self::WireguardPresharedKey => "credential-pattern-wireguard-preshared-key",
        }
    }

    fn available_since(self) -> u32 {
        match self {
            Self::UriUserPassword => URI_USERINFO_RULE_VERSION,
            Self::WireguardPrivateKey | Self::WireguardPresharedKey => {
                WIREGUARD_CONFIG_RULE_VERSION
            }
            _ => CREDENTIAL_PATTERN_RULE_VERSION,
        }
    }

    fn wireguard_key(self) -> bool {
        matches!(
            self,
            Self::WireguardPrivateKey | Self::WireguardPresharedKey
        )
    }

    fn applies_to(self, format: Format) -> bool {
        if self.wireguard_key() {
            format == Format::WireguardConfig
        } else {
            format.text_format()
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct CredentialPatterns(u8);

impl CredentialPatterns {
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn insert(&mut self, pattern: CredentialPattern) {
        self.0 |= pattern as u8;
    }

    pub fn iter(self) -> impl Iterator<Item = CredentialPattern> {
        CredentialPattern::ALL
            .into_iter()
            .filter(move |pattern| self.0 & (*pattern as u8) != 0)
    }

    fn valid_for(
        self,
        version: u32,
        format: Format,
        prefix_only: bool,
        kinds: CredentialValueKinds,
    ) -> bool {
        self.is_empty()
            || (!prefix_only
                && self.iter().all(|pattern| {
                    pattern.available_since() <= version
                        && pattern.applies_to(format)
                        && (!pattern.wireguard_key()
                            || kinds
                                .iter()
                                .any(|kind| kind == CredentialValueKind::Literal))
                }))
    }
}

impl From<CredentialPatterns> for u8 {
    fn from(patterns: CredentialPatterns) -> Self {
        patterns.0
    }
}

impl TryFrom<u8> for CredentialPatterns {
    type Error = &'static str;

    fn try_from(mask: u8) -> Result<Self, Self::Error> {
        (mask <= 63)
            .then_some(Self(mask))
            .ok_or("unknown credential pattern")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatEvidence {
    Detected(Format),
    PrefixSample,
    PotentialCredentialField,
    CredentialValue(CredentialValueKind),
    CredentialPattern(CredentialPattern),
    SopsProvider(SopsProvider),
}

fn read_label<'de, D: Deserializer<'de>>(d: D) -> Result<FormatEvidence, D::Error> {
    let label = String::deserialize(d)?;
    FormatEvidence::from_label(&label)
        .ok_or_else(|| serde::de::Error::custom("unknown format label"))
}

fn write_label<S: Serializer>(label: &FormatEvidence, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(label.label())
}

impl FormatEvidence {
    const FIELD_LABEL: &str = "potential-credential-field";
    const PREFIX_LABEL: &str = "prefix-sample";

    pub fn rule_id(self) -> String {
        self.versioned_rule_id(RULE_VERSION)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Detected(format) => format.label(),
            Self::PrefixSample => Self::PREFIX_LABEL,
            Self::PotentialCredentialField => Self::FIELD_LABEL,
            Self::CredentialValue(kind) => kind.rule(),
            Self::CredentialPattern(pattern) => pattern.rule(),
            Self::SopsProvider(provider) => provider.label(),
        }
    }

    fn is_credential_observation(self) -> bool {
        matches!(
            self,
            Self::PotentialCredentialField | Self::CredentialValue(_) | Self::CredentialPattern(_)
        )
    }

    pub fn credential_observations() -> impl Iterator<Item = Self> {
        std::iter::once(Self::PotentialCredentialField)
            .chain(
                CredentialValueKind::ALL
                    .into_iter()
                    .map(Self::CredentialValue),
            )
            .chain(
                CredentialPattern::ALL
                    .into_iter()
                    .map(Self::CredentialPattern),
            )
    }

    fn credential_observations_at(version: u32) -> impl Iterator<Item = Self> {
        Self::credential_observations()
            .filter(move |evidence| evidence.available_since() <= version)
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            Self::FIELD_LABEL => Some(Self::PotentialCredentialField),
            Self::PREFIX_LABEL => Some(Self::PrefixSample),
            _ => Format::from_label(label)
                .map(Self::Detected)
                .or_else(|| {
                    CredentialValueKind::ALL
                        .into_iter()
                        .find(|kind| kind.rule() == label)
                        .map(Self::CredentialValue)
                })
                .or_else(|| {
                    CredentialPattern::ALL
                        .into_iter()
                        .find(|pattern| pattern.rule() == label)
                        .map(Self::CredentialPattern)
                })
                .or_else(|| {
                    SopsProvider::ALL
                        .into_iter()
                        .find(|provider| provider.label() == label)
                        .map(Self::SopsProvider)
                }),
        }
    }

    fn versioned_rule_id(self, version: u32) -> String {
        format!("format.v{version}.{}", self.label())
    }

    pub fn from_observation(observation: &Observation) -> Option<Self> {
        if observation.method != Method::SyntheticTest {
            return None;
        }
        Self::from_rule_id(&observation.rule_id)
    }

    pub fn from_rule_id(rule: &str) -> Option<Self> {
        let (version, label) = rule.strip_prefix("format.v")?.split_once('.')?;
        if !version.bytes().all(|b| b.is_ascii_digit()) || version.starts_with('0') {
            return None;
        }
        let version = version.parse().ok()?;
        if !supported_rule_version(version) {
            return None;
        }
        let evidence = Self::from_label(label)?;
        (version >= evidence.available_since()).then_some(evidence)
    }

    fn available_since(self) -> u32 {
        match self {
            Self::PotentialCredentialField => FIRST_SUPPORTED_RULE_VERSION,
            Self::PrefixSample => PREFIX_RULE_VERSION,
            Self::Detected(format) => format.available_since(),
            Self::CredentialValue(_) => FIELD_VALUE_RULE_VERSION,
            Self::CredentialPattern(pattern) => pattern.available_since(),
            Self::SopsProvider(_) => SOPS_PROVIDER_RULE_VERSION,
        }
    }
}

/// A pipe projection of closed format and credential field evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatSnapshot {
    schema_version: u8,
    rule_version: u32,
    observed_at: String,
    samples: Vec<Sample>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    tree_coverage: Option<FormatTreeCoverage>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_record"
    )]
    tree_skips: Option<FormatTreeSkips>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    credential_value_kinds: Option<SampleKinds>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_record"
    )]
    filename: Option<FormatFilenameEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    prefix_mask: Option<PrefixMask>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_record"
    )]
    tree_window: Option<FormatTreeWindow>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    credential_patterns: Option<PackedPatterns>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    sops_providers: Option<Vec<SopsProviders>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    extended_state_read: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_record"
    )]
    terraform_resources: Option<TerraformResources>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_record"
    )]
    registry_auth: Option<registry_auth::RegistryAuthDetails>,
}

/// In paged snapshots the packed kind already expresses the hint bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum Sample {
    Legacy(Format, bool),
    Compact(Format),
}

impl Sample {
    fn format(self) -> Format {
        match self {
            Self::Legacy(format, _) | Self::Compact(format) => format,
        }
    }

    fn hint(self, kinds: CredentialValueKinds) -> bool {
        match self {
            Self::Legacy(_, hint) => hint,
            Self::Compact(_) => !kinds.is_empty(),
        }
    }
}

/// One bit per sample position. Hex preserves all 64 bits in JSON readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct PrefixMask(u64);

impl TryFrom<String> for PrefixMask {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() != 16
            || !value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("invalid prefix mask");
        }
        let bits = u64::from_str_radix(&value, 16).map_err(|_| "invalid prefix mask")?;
        (bits != 0).then_some(Self(bits)).ok_or("empty prefix mask")
    }
}

impl From<PrefixMask> for String {
    fn from(mask: PrefixMask) -> Self {
        format!("{:016x}", mask.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum SampleKinds {
    List(Vec<CredentialValueKinds>),
    Packed(PackedKinds),
}

impl SampleKinds {
    fn as_slice(&self) -> &[CredentialValueKinds] {
        match self {
            Self::List(kinds) | Self::Packed(PackedKinds(kinds)) => kinds,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct PackedKinds(Vec<CredentialValueKinds>);

impl TryFrom<String> for PackedKinds {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        unpack_masks(&value).map(Self)
    }
}

impl From<PackedKinds> for String {
    fn from(kinds: PackedKinds) -> Self {
        pack_masks(kinds.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct PackedPatterns(Vec<CredentialPatterns>);

impl TryFrom<String> for PackedPatterns {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let Some(extended) = value.strip_prefix('~') else {
            return unpack_masks(&value).map(Self);
        };
        let (pairs, remainder) = extended.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() || pairs.len() > MAX_SAMPLES {
            return Err("invalid extended sample masks");
        }
        let masks: Vec<_> = pairs
            .iter()
            .map(|&[high, low]| {
                CredentialPatterns::try_from(mask_digit(high)? * 16 + mask_digit(low)?)
            })
            .collect::<Result<_, _>>()?;
        if masks.iter().all(|mask| u8::from(*mask) < 16) {
            return Err("unnecessary extended sample masks");
        }
        Ok(Self(masks))
    }
}

impl From<PackedPatterns> for String {
    fn from(patterns: PackedPatterns) -> Self {
        if patterns.0.iter().all(|mask| u8::from(*mask) < 16) {
            return pack_masks(patterns.0);
        }
        let mut output = String::with_capacity(1 + 2 * patterns.0.len());
        output.push('~');
        for mask in patterns.0 {
            let bits = usize::from(u8::from(mask));
            output.push(char::from(MASK_DIGITS[bits / 16]));
            output.push(char::from(MASK_DIGITS[bits % 16]));
        }
        output
    }
}

const MASK_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn mask_digit(byte: u8) -> Result<u8, &'static str> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("invalid sample mask"),
    }
}

fn unpack_masks<T: TryFrom<u8>>(value: &str) -> Result<Vec<T>, &'static str> {
    if value.len() > MAX_SAMPLES {
        return Err("too many sample masks");
    }
    value
        .bytes()
        .map(|byte| T::try_from(mask_digit(byte)?).map_err(|_| "unknown sample mask"))
        .collect()
}

fn pack_masks<T: Into<u8>>(masks: Vec<T>) -> String {
    masks
        .into_iter()
        .map(|mask| char::from(MASK_DIGITS[usize::from(mask.into())]))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FormatFilenameEvidence {
    registry_version: u32,
    profiles: Vec<Option<Profile>>,
}

fn decode_record<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    record(d).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatTreeCoverage {
    pub entries_visited: u16,
    pub files_classified: u16,
    pub skipped_oversized: u16,
    pub skipped_sample_limit: u16,
}

impl FormatTreeCoverage {
    pub fn exceeds_default_entry_budget(self) -> bool {
        self.entries_visited > DEFAULT_TREE_ENTRIES
    }

    fn counted_files(self) -> usize {
        usize::from(self.files_classified)
            + usize::from(self.skipped_oversized)
            + usize::from(self.skipped_sample_limit)
    }
}

/// Entries pinned and counted without opening their contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatTreeSkips {
    pub symlinks: u16,
    pub special: u16,
    pub hard_links: u16,
}

impl FormatTreeSkips {
    fn total(self) -> usize {
        usize::from(self.symlinks) + usize::from(self.special) + usize::from(self.hard_links)
    }
}

/// Positions count eligible files in one observation of the requested tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatTreeWindow {
    pub after_sample: u16,
    pub next_after: Option<u16>,
}

impl FormatTreeWindow {
    fn new(after_sample: u16, coverage: FormatTreeCoverage, skipped: usize) -> Option<Self> {
        let last = after_sample.checked_add(coverage.files_classified)?;
        if usize::from(after_sample) + coverage.counted_files() + skipped
            > usize::from(coverage.entries_visited)
        {
            return None;
        }
        Some(Self {
            after_sample,
            next_after: (coverage.skipped_sample_limit > 0).then_some(last),
        })
    }
}

fn decode_present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl FormatSnapshot {
    pub fn new(observed_at: &str, samples: Vec<(Format, bool)>) -> Option<Self> {
        Self::from_samples(observed_at, samples, None, None, None)
    }

    pub fn from_tree(
        observed_at: &str,
        samples: Vec<(Format, bool)>,
        coverage: FormatTreeCoverage,
    ) -> Option<Self> {
        Self::from_samples(observed_at, samples, Some(coverage), None, None)
    }

    pub fn with_credential_values(
        observed_at: &str,
        samples: Vec<(Format, CredentialValueKinds)>,
        tree_coverage: Option<FormatTreeCoverage>,
    ) -> Option<Self> {
        Self::with_prefix_samples(observed_at, samples, tree_coverage, Vec::new())
    }

    /// Identify the positions whose observations used only a leading file window.
    pub fn with_prefix_samples(
        observed_at: &str,
        samples: Vec<(Format, CredentialValueKinds)>,
        tree_coverage: Option<FormatTreeCoverage>,
        prefix_samples: Vec<usize>,
    ) -> Option<Self> {
        let (samples, kinds) = samples
            .into_iter()
            .map(|(format, kinds)| ((format, !kinds.is_empty()), kinds))
            .unzip();
        let mut mask = 0;
        for index in prefix_samples {
            let bit = 1u64.checked_shl(u32::try_from(index).ok()?)?;
            if mask & bit != 0 {
                return None;
            }
            mask |= bit;
        }
        let prefixes = (mask != 0).then_some(PrefixMask(mask));
        Self::from_samples(observed_at, samples, tree_coverage, Some(kinds), prefixes)
    }

    pub fn with_filename_profiles(
        mut self,
        registry_version: u32,
        profiles: Vec<Option<Profile>>,
    ) -> Option<Self> {
        self.schema_version = self.schema_version.max(3);
        self.filename = Some(FormatFilenameEvidence {
            registry_version,
            profiles,
        });
        self.valid().then_some(self)
    }

    pub fn with_tree_window(mut self, after_sample: u16) -> Option<Self> {
        self.tree_window = Some(FormatTreeWindow::new(
            after_sample,
            self.tree_coverage?,
            self.tree_skips.map_or(0, FormatTreeSkips::total),
        )?);
        self.schema_version = self.schema_version.max(5);
        self.pack_samples()?;
        self.valid().then_some(self)
    }

    /// Attach independently observed lexical credential shapes in sample order.
    pub fn with_credential_patterns(mut self, patterns: Vec<CredentialPatterns>) -> Option<Self> {
        if patterns.len() != self.samples.len() {
            return None;
        }
        if patterns.iter().all(CredentialPatterns::is_empty) {
            return self.credential_patterns.is_none().then_some(self);
        }
        self.credential_patterns = Some(PackedPatterns(patterns));
        self.schema_version = self.schema_version.max(6);
        self.pack_samples()?;
        self.valid().then_some(self)
    }

    pub fn with_tree_skips(mut self, skips: FormatTreeSkips) -> Option<Self> {
        self.tree_skips = Some(skips);
        self.schema_version = self.schema_version.max(7);
        self.pack_samples()?;
        self.valid().then_some(self)
    }

    /// Archive provider kinds in sample order, without recipient identifiers.
    pub fn with_sops_providers(mut self, providers: Vec<SopsProviders>) -> Option<Self> {
        if providers.len() != self.samples.len() {
            return None;
        }
        if providers.iter().all(SopsProviders::is_empty) {
            return self.sops_providers.is_none().then_some(self);
        }
        self.sops_providers = Some(providers);
        self.schema_version = self.schema_version.max(10);
        self.pack_samples()?;
        self.valid().then_some(self)
    }

    fn pack_samples(&mut self) -> Option<()> {
        for sample in &mut self.samples {
            *sample = Sample::Compact(sample.format());
        }
        let kinds = self.credential_value_kinds.take()?;
        self.credential_value_kinds = Some(SampleKinds::Packed(PackedKinds(match kinds {
            SampleKinds::List(inner) | SampleKinds::Packed(PackedKinds(inner)) => inner,
        })));
        Some(())
    }

    fn from_samples(
        observed_at: &str,
        samples: Vec<(Format, bool)>,
        tree_coverage: Option<FormatTreeCoverage>,
        credential_value_kinds: Option<Vec<CredentialValueKinds>>,
        prefix_mask: Option<PrefixMask>,
    ) -> Option<Self> {
        let (schema_version, rule_version) = if prefix_mask.is_some() {
            let schema = if tree_coverage.is_some() {
                4
            } else if samples.len() == 1 {
                9
            } else {
                11
            };
            (schema, RULE_VERSION)
        } else {
            let schema = if tree_coverage.is_some() { 2 } else { 1 };
            let rule = if credential_value_kinds.is_some() {
                RULE_VERSION
            } else {
                OPENPGP_RULE_VERSION
            };
            (schema, rule)
        };
        let mut snapshot = Self {
            schema_version,
            rule_version,
            observed_at: observed_at.into(),
            samples: samples
                .into_iter()
                .map(|(format, hint)| Sample::Legacy(format, hint))
                .collect(),
            tree_coverage,
            tree_skips: None,
            credential_value_kinds: credential_value_kinds.map(|kinds| {
                if prefix_mask.is_some() {
                    SampleKinds::Packed(PackedKinds(kinds))
                } else {
                    SampleKinds::List(kinds)
                }
            }),
            filename: None,
            prefix_mask,
            tree_window: None,
            credential_patterns: None,
            sops_providers: None,
            extended_state_read: false,
            terraform_resources: None,
            registry_auth: None,
        };
        if tree_coverage.is_some_and(FormatTreeCoverage::exceeds_default_entry_budget) {
            snapshot.schema_version = 8;
            snapshot.pack_samples()?;
        } else if snapshot.schema_version == 11 {
            snapshot.pack_samples()?;
        }
        snapshot.valid().then_some(snapshot)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES
            || bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{')
        {
            return None;
        }
        let snapshot: Self = serde_json::from_slice(bytes).ok()?;
        snapshot.valid().then_some(snapshot)
    }

    /// Validate and serialize a fresh, bounded record for persistence.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    /// A stored record must match the canonical encoding the adapter writes.
    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let snapshot = Self::decode(bytes)?;
        (snapshot.encode()? == bytes).then_some(snapshot)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<FormatRunSummary> {
        let snapshot = Self::decode_stored(bytes)?;
        let field_hints = snapshot.findings().filter(|(_, hint)| *hint).count();
        let filename = snapshot
            .filename
            .as_ref()
            .map(|filename| FormatFilenameSummary {
                registry_version: filename.registry_version,
                profiled: filename.profiles.iter().flatten().count(),
                field_hints_without_profile: filename
                    .profiles
                    .iter()
                    .zip(snapshot.findings())
                    .filter(|(profile, (_, field_hint))| profile.is_none() && *field_hint)
                    .count(),
            });
        Some(FormatRunSummary {
            run: run.as_str().to_owned(),
            observed_at: snapshot.observed_at,
            snapshot_version: snapshot.schema_version,
            rule_version: snapshot.rule_version,
            samples: snapshot.samples.len(),
            field_hints,
            samples_with_credential_patterns: snapshot.credential_patterns.map(|patterns| {
                patterns
                    .0
                    .iter()
                    .filter(|patterns| !patterns.is_empty())
                    .count()
            }),
            tree_coverage: snapshot.tree_coverage,
            tree_skips: snapshot.tree_skips,
            tree_window: snapshot.tree_window,
            prefix_samples: snapshot
                .prefix_mask
                .map(|mask| mask.0.count_ones() as usize),
            filename,
        })
    }

    pub fn observed_at(&self) -> &str {
        &self.observed_at
    }

    pub fn tree_coverage(&self) -> Option<FormatTreeCoverage> {
        self.tree_coverage
    }

    pub fn tree_skips(&self) -> Option<FormatTreeSkips> {
        self.tree_skips
    }

    pub fn tree_window(&self) -> Option<FormatTreeWindow> {
        self.tree_window
    }

    /// Project one report-local sample without the filename profile or other samples.
    pub fn with_extended_state_read(mut self) -> Option<Self> {
        self.extended_state_read = true;
        self.valid().then_some(self)
    }

    pub fn with_terraform_resources(mut self, resources: TerraformResources) -> Option<Self> {
        self.terraform_resources = Some(resources);
        self.valid().then_some(self)
    }

    pub fn with_registry_auth(
        mut self,
        details: registry_auth::RegistryAuthDetails,
    ) -> Option<Self> {
        self.registry_auth = Some(details);
        self.valid().then_some(self)
    }

    pub fn sample_evidence(&self, position: u8) -> Option<SampleEvidence> {
        if !self.valid() {
            return None;
        }
        let index = usize::from(position);
        self.samples.get(index)?;
        let prefix_only = self.is_prefix(index);
        let observations = self
            .content_observations_at(index)
            .chain(prefix_only.then_some(FormatEvidence::PrefixSample))
            .map(FormatEvidence::label)
            .collect();
        Some(SampleEvidence {
            position,
            observed_at: self.observed_at.clone(),
            rule_version: self.rule_version,
            prefix_only,
            extended_state_read: self.extended_state_read,
            terraform_resources: self.terraform_resources.clone(),
            registry_auth: self.registry_auth.clone(),
            observations,
        })
    }

    fn content_observations_at(&self, index: usize) -> impl Iterator<Item = FormatEvidence> {
        let sample = self.samples[index];
        let kinds = self
            .credential_value_kinds
            .as_ref()
            .map_or_else(Default::default, |kinds| kinds.as_slice()[index]);
        let patterns = self
            .credential_patterns
            .as_ref()
            .map_or_else(Default::default, |patterns| patterns.0[index]);
        content_observations(
            sample.format(),
            sample.hint(kinds),
            kinds,
            patterns,
            self.sops_providers_at(index),
        )
    }

    fn sops_providers_at(&self, index: usize) -> SopsProviders {
        self.sops_providers
            .as_ref()
            .map_or_else(Default::default, |providers| providers[index])
    }

    fn findings(&self) -> impl Iterator<Item = (Format, bool)> + '_ {
        let kinds = self
            .credential_value_kinds
            .as_ref()
            .map_or(&[][..], SampleKinds::as_slice);
        self.samples.iter().enumerate().map(move |(index, sample)| {
            (
                sample.format(),
                sample.hint(kinds.get(index).copied().unwrap_or_default()),
            )
        })
    }

    fn valid(&self) -> bool {
        let count = self.samples.len();
        let skipped = self.tree_skips.map_or(0, FormatTreeSkips::total);
        let valid_version = match (
            self.schema_version,
            &self.filename,
            self.tree_coverage,
            self.prefix_mask,
            self.tree_window,
        ) {
            (1, None, None, None, None)
            | (2, None, Some(_), None, None)
            | (3, Some(_), _, None, None) => self.rule_version != PREFIX_RULE_VERSION,
            (4, _, Some(_), Some(_), None) => self.rule_version >= PREFIX_RULE_VERSION,
            (5, _, Some(_), _, Some(_)) => self.rule_version >= TREE_WINDOW_RULE_VERSION,
            (6, _, _, _, _) => {
                self.rule_version >= CREDENTIAL_PATTERN_RULE_VERSION
                    && self.credential_patterns.is_some()
            }
            (7, _, Some(_), _, _) => self.rule_version >= CREDENTIAL_PATTERN_RULE_VERSION,
            (8, _, Some(coverage), _, _) => {
                coverage.exceeds_default_entry_budget()
                    && self.rule_version >= CREDENTIAL_PATTERN_RULE_VERSION
            }
            (9, None, None, Some(PrefixMask(1)), None) => {
                count == 1 && self.rule_version >= PREFIX_RULE_VERSION
            }
            (10, _, _, _, _) => self.rule_version >= SOPS_PROVIDER_RULE_VERSION,
            (11, None, None, Some(mask), None) => {
                count > 1 && mask.0 & 1 == 0 && self.rule_version >= PREFIX_RULE_VERSION
            }
            _ => false,
        };
        let valid_window = self.tree_window.is_none_or(|window| {
            self.tree_coverage
                .and_then(|coverage| FormatTreeWindow::new(window.after_sample, coverage, skipped))
                == Some(window)
        });
        let valid_prefixes = self.prefix_mask.is_none_or(|mask| {
            (matches!(self.schema_version, 9 | 11)
                || self
                    .tree_coverage
                    .is_some_and(|coverage| coverage.skipped_oversized == 0))
                && (u64::BITS - mask.0.leading_zeros()) as usize <= count
        });
        let valid_filename = self.filename.as_ref().is_none_or(|filename| {
            (2..=PROFILE_REGISTRY_VERSION).contains(&filename.registry_version)
                && filename.profiles.len() == count
                && filename.profiles.iter().flatten().all(|profile| {
                    *profile != Profile::UnprofiledFile
                        && profile.available_in(filename.registry_version)
                })
                && self.rule_version >= PASSWORD_FILE_RULE_VERSION
        });
        let valid_coverage = match self.tree_coverage {
            None => count > 0,
            Some(coverage) => {
                let entries = usize::from(coverage.entries_visited);
                let limit = if matches!(self.schema_version, 8 | 10) {
                    MAX_TREE_ENTRIES
                } else {
                    DEFAULT_TREE_ENTRIES
                };
                usize::from(coverage.files_classified) == count
                    && coverage.entries_visited <= limit
                    && coverage.counted_files() + skipped <= entries
                    && (coverage.skipped_sample_limit == 0 || count == MAX_SAMPLES)
            }
        };
        let valid_kinds = match &self.credential_value_kinds {
            Some(kinds) => {
                self.rule_version >= FIELD_VALUE_RULE_VERSION
                    && matches!(kinds, SampleKinds::Packed(_))
                        == matches!(self.schema_version, 4..=11)
                    && kinds.as_slice().len() == count
                    && kinds.as_slice().iter().zip(self.findings()).all(
                        |(&kinds, (format, hint))| {
                            kinds.matches_sample(format, hint, self.rule_version)
                        },
                    )
            }
            None => self.rule_version < FIELD_VALUE_RULE_VERSION,
        };
        let valid_patterns = self.credential_patterns.as_ref().is_none_or(|patterns| {
            matches!(self.schema_version, 6..=8 | 10 | 11)
                && patterns.0.len() == count
                && patterns.0.iter().any(|patterns| !patterns.is_empty())
                && patterns.0.iter().zip(&self.samples).enumerate().all(
                    |(index, (patterns, sample))| {
                        patterns.valid_for(
                            self.rule_version,
                            sample.format(),
                            self.is_prefix(index),
                            self.credential_value_kinds
                                .as_ref()
                                .and_then(|kinds| kinds.as_slice().get(index))
                                .copied()
                                .unwrap_or_default(),
                        )
                    },
                )
        });
        let valid_providers = self.sops_providers.as_ref().is_none_or(|providers| {
            providers.len() == count
                && providers.iter().any(|providers| !providers.is_empty())
                && providers.iter().zip(&self.samples).enumerate().all(
                    |(index, (providers, sample))| {
                        providers.valid_for(
                            self.rule_version,
                            sample.format(),
                            self.is_prefix(index),
                        )
                    },
                )
        });
        let valid_extended_state_read = !self.extended_state_read
            || (self.rule_version >= EXTENDED_TERRAFORM_STATE_RULE_VERSION
                && self.tree_coverage.is_none()
                && self.prefix_mask.is_none()
                && self.filename.is_none()
                && count == 1
                && self.samples[0].format() == Format::TerraformStateJson);
        let valid_terraform_resources = self.terraform_resources.as_ref().is_none_or(|resources| {
            self.extended_state_read
                && self.rule_version >= TERRAFORM_RESOURCE_POSITIONS_RULE_VERSION
                && self.credential_value_kinds.as_ref().is_some_and(|kinds| {
                    kinds
                        .as_slice()
                        .first()
                        .is_some_and(|&kinds| resources.valid(kinds))
                })
        });
        let valid_registry_auth = self.registry_auth.as_ref().is_none_or(|details| {
            self.rule_version >= REGISTRY_AUTH_DETAILS_RULE_VERSION
                && self.tree_coverage.is_none()
                && self.prefix_mask.is_none()
                && count == 1
                && self.credential_value_kinds.as_ref().is_some_and(|kinds| {
                    kinds
                        .as_slice()
                        .first()
                        .is_some_and(|&kinds| details.valid(self.samples[0].format(), kinds))
                })
        });
        valid_version
            && valid_extended_state_read
            && valid_terraform_resources
            && valid_registry_auth
            && (matches!(self.schema_version, 8 | 10)
                || (self.schema_version == 7) == self.tree_skips.is_some())
            && (self.tree_skips.is_none() || self.tree_coverage.is_some())
            && valid_window
            && valid_prefixes
            && valid_filename
            && valid_coverage
            && valid_kinds
            && valid_patterns
            && valid_providers
            && (self.schema_version == 11
                || (self.schema_version == 10) == self.sops_providers.is_some())
            && supported_rule_version(self.rule_version)
            && count <= MAX_SAMPLES
            && self.samples.iter().all(|sample| {
                matches!(sample, Sample::Compact(_))
                    == matches!(self.schema_version, 5..=8 | 10 | 11)
            })
            && timestamp(&self.observed_at).is_ok()
            && self.findings().enumerate().all(|(index, (format, hint))| {
                if self.is_prefix(index) {
                    return !hint
                        && format.prefix_format()
                        && format.available_since() <= self.rule_version;
                }
                format.valid_whole_sample(self.rule_version, hint)
            })
    }

    /// Whether this sample contains evidence from a bounded prefix.
    pub fn is_prefix(&self, index: usize) -> bool {
        index < u64::BITS as usize
            && self
                .prefix_mask
                .is_some_and(|mask| mask.0 & (1u64 << index) != 0)
    }

    pub fn graph(&self) -> Result<ValidatedGraph, GraphError> {
        if !self.valid() {
            return Err(GraphError::InvalidEvidence);
        }
        let mut graph = Graph {
            schema_version: 1,
            nodes: vec![Node::Source {
                id: SOURCE.into(),
                domain_id: DOMAIN.into(),
                source_type: if self.tree_coverage.is_some() || self.filename.is_some() {
                    SourceType::Filesystem
                } else {
                    SourceType::Other
                },
            }],
            scan_runs: vec![ScanRun {
                id: RUN.into(),
                source_id: SOURCE.into(),
                started_at: self.observed_at.clone(),
                completed_at: Some(self.observed_at.clone()),
                coverage: Coverage::Partial,
            }],
            observations: vec![],
            relationships: vec![],
        };
        for (index, (format, field_hint)) in self.findings().enumerate() {
            let subject = sample_id(index);
            let observation = |kind, evidence: FormatEvidence| Observation {
                id: format!("observation.{kind}.{index:02}"),
                scan_run_id: RUN.into(),
                observed_at: self.observed_at.clone(),
                method: Method::SyntheticTest,
                subject_id: subject.clone(),
                rule_id: evidence.versioned_rule_id(self.rule_version),
            };
            graph
                .observations
                .push(observation("format", FormatEvidence::Detected(format)));
            for component in format.pem_components() {
                graph.observations.push(observation(
                    component.label(),
                    FormatEvidence::Detected(component),
                ));
            }
            if self.is_prefix(index) {
                graph
                    .observations
                    .push(observation("prefix", FormatEvidence::PrefixSample));
            }
            if let Some((registry_version, profile)) = self.filename.as_ref().and_then(|filename| {
                filename.profiles[index].map(|profile| (filename.registry_version, profile))
            }) {
                graph.observations.push(Observation {
                    id: format!("observation.profile.{index:02}"),
                    scan_run_id: RUN.into(),
                    observed_at: self.observed_at.clone(),
                    method: Method::Filename,
                    subject_id: subject.clone(),
                    rule_id: format!("profile.v{registry_version}.{}", profile.label()),
                });
            }
            if field_hint {
                graph.observations.push(observation(
                    "field",
                    FormatEvidence::PotentialCredentialField,
                ));
            }
            if let Some(kinds) = &self.credential_value_kinds {
                for kind in kinds.as_slice()[index].iter() {
                    graph.observations.push(observation(
                        kind.rule(),
                        FormatEvidence::CredentialValue(kind),
                    ));
                }
            }
            if let Some(patterns) = &self.credential_patterns {
                for pattern in patterns.0[index].iter() {
                    graph.observations.push(observation(
                        pattern.rule(),
                        FormatEvidence::CredentialPattern(pattern),
                    ));
                }
            }
            for provider in self.sops_providers_at(index).iter() {
                graph.observations.push(observation(
                    provider.label(),
                    FormatEvidence::SopsProvider(provider),
                ));
            }
            graph.nodes.push(Node::Occurrence {
                id: subject.clone(),
                source_id: SOURCE.into(),
                locator_id: subject,
                version_id: None,
            });
        }
        validate(graph, DOMAIN, ValidationMode::Synthetic)
    }
}

fn sample_id(index: usize) -> String {
    format!("sample.{index:02}")
}

// Format label, field hint, all value kinds and all lexical patterns.
// Mixed PEM samples have only three format observations.
const MAX_SAMPLE_OBSERVATIONS: usize =
    2 + CredentialValueKind::ALL.len() + CredentialPattern::ALL.len() + SopsProvider::ALL.len();

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SampleEvidenceWire")]
pub struct SampleEvidence {
    pub position: u8,
    pub observed_at: String,
    pub rule_version: u32,
    pub prefix_only: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub extended_state_read: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terraform_resources: Option<TerraformResources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_auth: Option<registry_auth::RegistryAuthDetails>,
    pub observations: Vec<&'static str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleEvidenceWire {
    position: u8,
    observed_at: String,
    rule_version: u32,
    prefix_only: bool,
    #[serde(default)]
    extended_state_read: bool,
    #[serde(default, deserialize_with = "decode_record")]
    terraform_resources: Option<TerraformResources>,
    #[serde(default, deserialize_with = "decode_record")]
    registry_auth: Option<registry_auth::RegistryAuthDetails>,
    observations: Vec<String>,
}

impl TryFrom<SampleEvidenceWire> for SampleEvidence {
    type Error = &'static str;

    fn try_from(wire: SampleEvidenceWire) -> Result<Self, Self::Error> {
        let error = "invalid format observations";
        if wire.observations.len() > MAX_SAMPLE_OBSERVATIONS {
            return Err(error);
        }
        let observations = wire
            .observations
            .iter()
            .map(|label| {
                FormatEvidence::from_label(label)
                    .map(FormatEvidence::label)
                    .ok_or(error)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let sample = Self {
            position: wire.position,
            observed_at: wire.observed_at,
            rule_version: wire.rule_version,
            prefix_only: wire.prefix_only,
            extended_state_read: wire.extended_state_read,
            terraform_resources: wire.terraform_resources,
            registry_auth: wire.registry_auth,
            observations,
        };
        sample.valid().then_some(sample).ok_or(error)
    }
}

impl SampleEvidence {
    pub fn allows_extended_state_read(&self) -> bool {
        self.extended_state_read
            && !self.prefix_only
            && self.position == 0
            && self.rule_version >= EXTENDED_TERRAFORM_STATE_RULE_VERSION
            && self.observations.first() == Some(&Format::TerraformStateJson.label())
    }

    pub(crate) fn valid(&self) -> bool {
        if usize::from(self.position) >= MAX_SAMPLES
            || !supported_rule_version(self.rule_version)
            || self.observations.len() > MAX_SAMPLE_OBSERVATIONS
            || timestamp(&self.observed_at).is_err()
            || (self.extended_state_read && !self.allows_extended_state_read())
            || (self.terraform_resources.is_some()
                && (!self.extended_state_read
                    || self.rule_version < TERRAFORM_RESOURCE_POSITIONS_RULE_VERSION))
            || (self.registry_auth.is_some()
                && (self.prefix_only
                    || self.position != 0
                    || self.rule_version < REGISTRY_AUTH_DETAILS_RULE_VERSION))
        {
            return false;
        }
        let Some(FormatEvidence::Detected(format)) = self
            .observations
            .first()
            .and_then(|label| FormatEvidence::from_label(label))
        else {
            return false;
        };
        let mut field = false;
        let mut kinds = CredentialValueKinds::default();
        let mut patterns = CredentialPatterns::default();
        let mut providers = SopsProviders::default();
        for label in &self.observations[1..] {
            match FormatEvidence::from_label(label) {
                Some(evidence) if evidence.available_since() <= self.rule_version => match evidence
                {
                    FormatEvidence::PotentialCredentialField => field = true,
                    FormatEvidence::CredentialValue(kind) => kinds |= kind.into(),
                    FormatEvidence::CredentialPattern(pattern) => patterns.insert(pattern),
                    FormatEvidence::SopsProvider(provider) => providers.insert(provider),
                    FormatEvidence::PrefixSample | FormatEvidence::Detected(_) => {}
                },
                _ => return false,
            }
        }
        if self.prefix_only {
            return self.rule_version >= PREFIX_RULE_VERSION
                && format.prefix_format()
                && format.available_since() <= self.rule_version
                && self.observations == [format.label(), FormatEvidence::PrefixSample.label()];
        }
        format.valid_whole_sample(self.rule_version, field)
            && self
                .terraform_resources
                .as_ref()
                .is_none_or(|resources| resources.valid(kinds))
            && self
                .registry_auth
                .as_ref()
                .is_none_or(|details| details.valid(format, kinds))
            && (self.rule_version < FIELD_VALUE_RULE_VERSION
                || kinds.matches_sample(format, field, self.rule_version))
            && patterns.valid_for(self.rule_version, format, false, kinds)
            && providers.valid_for(self.rule_version, format, false)
            && content_observations(format, field, kinds, patterns, providers)
                .map(FormatEvidence::label)
                .eq(self.observations.iter().copied())
    }
}

fn content_observations(
    format: Format,
    field: bool,
    kinds: CredentialValueKinds,
    patterns: CredentialPatterns,
    providers: SopsProviders,
) -> impl Iterator<Item = FormatEvidence> {
    std::iter::once(FormatEvidence::Detected(format))
        .chain(format.pem_components().map(FormatEvidence::Detected))
        .chain(field.then_some(FormatEvidence::PotentialCredentialField))
        .chain(kinds.iter().map(FormatEvidence::CredentialValue))
        .chain(patterns.iter().map(FormatEvidence::CredentialPattern))
        .chain(providers.iter().map(FormatEvidence::SopsProvider))
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatRunSummary {
    pub run: String,
    pub observed_at: String,
    pub snapshot_version: u8,
    pub rule_version: u32,
    pub samples: usize,
    pub field_hints: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samples_with_credential_patterns: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_coverage: Option<FormatTreeCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_skips: Option<FormatTreeSkips>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_window: Option<FormatTreeWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_samples: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<FormatFilenameSummary>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatFilenameSummary {
    pub registry_version: u32,
    pub profiled: usize,
    pub field_hints_without_profile: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatPage {
    pub schema_version: u8,
    pub runs: Vec<FormatRunSummary>,
    pub next_after: Option<String>,
}

impl FormatPage {
    /// The adapter supplies a validated, ordered window with one lookahead.
    pub fn from_window(mut runs: Vec<FormatRunSummary>) -> Option<Self> {
        if runs.len() > FORMAT_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > FORMAT_PAGE_SIZE {
            runs.truncate(FORMAT_PAGE_SIZE);
            runs.last().map(|last| last.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

/// Immutable observations within a synthetic format run. Run IDs and sample
/// positions are local to this collection and grant no identity linkage.
pub trait FormatStore {
    type Error;

    fn put_format(&mut self, run: &RunId, snapshot: &FormatSnapshot) -> Result<(), Self::Error>;
    fn read_format(&mut self, run: &RunId) -> Result<Option<FormatSnapshot>, Self::Error>;
    /// List after an exclusive run ID in the adapter's run ID order.
    fn list_formats(&mut self, after: Option<&RunId>) -> Result<FormatPage, Self::Error>;
}
