//! Recognize bounded fragments of OpenSSH client and server configuration.
use super::{CredentialValueKind, CredentialValueKinds, Format, Hint};
use ds_domain::formats::lineage::ssh_config_files::{FileRole, ScopeKind};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::selected_file_lineage::{
        file_reference, format_snapshot_with_prefixes, project_recorded,
        project_recorded_with_prefixes, project_selected, targets,
    },
    ds_domain::formats::lineage::{
        ssh_config_files::{
            FileDeclaration, Scope, SshConfigFiles, MAX_SSH_CONFIG_FILE_DECLARATIONS,
        },
        FileReference, FormatLineage,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::{Component, Path},
};

const MAX_DIRECTIVES: usize = 128;
const MAX_ARGUMENTS: usize = 32;

#[derive(Clone, Copy)]
enum Directive {
    Scope(ScopeKind),
    File(FileRole),
    Include,
    SshOption,
    SingleArgument,
    ArgumentList,
}

fn directive(keyword: &str) -> Option<Directive> {
    use Directive::*;
    const GROUPS: &[(Directive, &[&str])] = &[
        (Scope(ScopeKind::Host), &["host"]),
        (Scope(ScopeKind::Match), &["match"]),
        (File(FileRole::Identity), &["identityfile"]),
        (File(FileRole::Certificate), &["certificatefile"]),
        (File(FileRole::UserKnownHosts), &["userknownhostsfile"]),
        (File(FileRole::GlobalKnownHosts), &["globalknownhostsfile"]),
        (Include, &["include"]),
        (
            SshOption,
            &[
                "identityagent",
                "identitiesonly",
                "hostkeyalias",
                "proxyjump",
                "stricthostkeychecking",
                "hostkeyalgorithms",
            ],
        ),
        (
            SingleArgument,
            &[
                "user",
                "port",
                "addressfamily",
                "batchmode",
                "bindaddress",
                "bindinterface",
                "canonicalizehostname",
                "ciphers",
                "compression",
                "connecttimeout",
                "connectionattempts",
                "controlmaster",
                "controlpath",
                "controlpersist",
                "dynamicforward",
                "escapechar",
                "exitonforwardfailure",
                "forwardagent",
                "forwardx11",
                "forwardx11trusted",
                "gssapiauthentication",
                "hashknownhosts",
                "hostname",
                "kbdinteractiveauthentication",
                "kexalgorithms",
                "loglevel",
                "macs",
                "passwordauthentication",
                "permitlocalcommand",
                "preferredauthentications",
                "pubkeyauthentication",
                "pubkeyacceptedalgorithms",
                "requesttty",
                "serveralivecountmax",
                "serveraliveinterval",
                "tcpkeepalive",
                "updatehostkeys",
                "verifyhostkeydns",
                "visualhostkey",
            ],
        ),
        (
            ArgumentList,
            &[
                "addkeystoagent",
                "canonicaldomains",
                "ignoreunknown",
                "ipqos",
                "localcommand",
                "localforward",
                "proxycommand",
                "remotecommand",
                "remoteforward",
                "sendenv",
                "setenv",
            ],
        ),
    ];
    GROUPS.iter().find_map(|&(kind, names)| {
        names
            .iter()
            .any(|name| keyword.eq_ignore_ascii_case(name))
            .then_some(kind)
    })
}

fn server_directive(keyword: &str) -> Option<Directive> {
    use Directive::*;
    const GROUPS: &[(Directive, &[&str])] = &[
        (Scope(ScopeKind::Match), &["match"]),
        (File(FileRole::AuthorizedKeys), &["authorizedkeysfile"]),
        (File(FileRole::TrustedUserCaKeys), &["trustedusercakeys"]),
        (File(FileRole::RevokedKeys), &["revokedkeys"]),
        (Include, &["include"]),
        (
            SshOption,
            &[
                "hostkey",
                "hostcertificate",
                "permitrootlogin",
                "listenaddress",
                "usepam",
            ],
        ),
        (
            SingleArgument,
            &[
                "addressfamily",
                "banner",
                "challengeresponseauthentication",
                "ciphers",
                "clientalivecountmax",
                "clientaliveinterval",
                "compression",
                "disableforwarding",
                "fingerprinthash",
                "gatewayports",
                "hostkeyalgorithms",
                "ignorerhosts",
                "kbdinteractiveauthentication",
                "kexalgorithms",
                "logingracetime",
                "loglevel",
                "macs",
                "maxauthtries",
                "maxsessions",
                "maxstartups",
                "passwordauthentication",
                "permitemptypasswords",
                "permittty",
                "permituserenvironment",
                "port",
                "pubkeyacceptedalgorithms",
                "pubkeyauthentication",
                "strictmodes",
                "syslogfacility",
                "tcpkeepalive",
                "x11forwarding",
            ],
        ),
        (
            ArgumentList,
            &[
                "acceptenv",
                "allowgroups",
                "allowusers",
                "authenticationmethods",
                "denygroups",
                "denyusers",
                "forcecommand",
                "permitopen",
                "permitlisten",
                "setenv",
                "subsystem",
            ],
        ),
    ];
    GROUPS.iter().find_map(|&(kind, names)| {
        names
            .iter()
            .any(|name| keyword.eq_ignore_ascii_case(name))
            .then_some(kind)
    })
}

fn separator(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

fn argument<'a>(input: &mut &'a str) -> Option<Option<&'a str>> {
    *input = input.trim_start_matches(separator);
    if input.is_empty() || input.starts_with('#') {
        return Some(None);
    }
    let (value, rest) = if let Some(quoted) = input.strip_prefix('"') {
        let (value, rest) = quoted.split_once('"')?;
        (value, rest)
    } else {
        let end = input.find(separator).unwrap_or(input.len());
        let (value, rest) = input.split_at(end);
        if value.contains(['\'', '"']) {
            return None;
        }
        (value, rest)
    };
    if value.contains(['\\', '\r']) || !rest.chars().next().is_none_or(separator) {
        return None;
    }
    *input = rest;
    Some(Some(value))
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    parse(input, false, |_, _| Some(())).or_else(|| parse(input, true, |_, _| Some(())))
}

fn parse(
    input: &str,
    server: bool,
    mut observe: impl FnMut(Directive, &str) -> Option<()>,
) -> Option<Hint> {
    if input.len() > super::MAX_INPUT
        || input
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    let mut directives = 0;
    let mut ssh_specific = false;
    let mut kinds = CredentialValueKinds::default();
    for line in input.lines() {
        let line = line.trim_start_matches(separator);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        directives += 1;
        if directives > MAX_DIRECTIVES {
            return None;
        }
        let split = line.find(|c| separator(c) || c == '=')?;
        let (key, tail) = line.split_at(split);
        let directive = if server {
            server_directive(key)
        } else {
            directive(key)
        }?;
        let tail = tail.trim_start_matches(separator);
        let mut tail = tail
            .strip_prefix('=')
            .unwrap_or(tail)
            .trim_start_matches(separator);
        if tail.starts_with('=') {
            return None;
        }
        let first = argument(&mut tail)??;
        if first.is_empty() {
            return None;
        }
        observe(directive, first)?;
        if matches!(
            directive,
            Directive::Scope(_)
                | Directive::Include
                | Directive::File(
                    FileRole::UserKnownHosts
                        | FileRole::GlobalKnownHosts
                        | FileRole::AuthorizedKeys
                )
                | Directive::ArgumentList
        ) {
            let mut count = 1;
            while let Some(value) = argument(&mut tail)? {
                count += 1;
                if count > MAX_ARGUMENTS {
                    return None;
                }
                if matches!(directive, Directive::File(FileRole::AuthorizedKeys))
                    && (first.eq_ignore_ascii_case("none")
                        || value.is_empty()
                        || value.eq_ignore_ascii_case("none"))
                {
                    return None;
                }
                if matches!(directive, Directive::File(_)) {
                    observe(directive, value)?;
                }
            }
        } else if argument(&mut tail)?.is_some() {
            return None;
        }
        match directive {
            Directive::File(role) => {
                ssh_specific = true;
                if role.credential() && !first.eq_ignore_ascii_case("none") {
                    kinds |= CredentialValueKind::Reference.into();
                }
            }
            Directive::SshOption => ssh_specific = true,
            Directive::Scope(_)
            | Directive::Include
            | Directive::SingleArgument
            | Directive::ArgumentList => {}
        }
    }
    let format = if server {
        Format::SshServerConfig
    } else {
        Format::SshClientConfig
    };
    ssh_specific.then(|| Hint::new(format, kinds))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_ssh_config_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at, base, Vec::new()))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_ssh_config_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |samples| {
        project(samples, at, base, Vec::new())
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_ssh_config_with_prefixes(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded_with_prefixes(guard, paths, super::MAX_INPUT, |files, prefixes| {
        project(files, at, base, prefixes)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(
    files: &[(&Path, &[u8])],
    at: &str,
    base: Option<&Path>,
    prefixes: Vec<usize>,
) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let input = std::str::from_utf8(files.first()?.1).ok()?;
    let targets = targets(files)?;
    let scope = |kind| Scope {
        kind,
        files: Vec::new(),
        deferred_includes: 0,
    };
    let mut scopes = vec![scope(ScopeKind::Global)];
    let mut declarations = 0;
    let server = detect(input)?.format == Format::SshServerConfig;
    let mut hint = parse(input, server, |directive, value| {
        let current = scopes.last_mut()?;
        match directive {
            Directive::Scope(kind) => scopes.push(scope(kind)),
            Directive::Include => current.deferred_includes += 1,
            Directive::File(role) => {
                declarations += 1;
                if declarations > MAX_SSH_CONFIG_FILE_DECLARATIONS {
                    return None;
                }
                let file = if value.eq_ignore_ascii_case("none") {
                    FileReference::Empty {}
                } else if value.is_empty()
                    || value.contains(['%', '$'])
                    || (role.server_key_policy() && !Path::new(value).is_absolute())
                    || Path::new(value)
                        .components()
                        .any(|part| part == Component::ParentDir)
                {
                    FileReference::Deferred {}
                } else {
                    file_reference(Some(value), base, &targets)
                };
                current.files.push(FileDeclaration { role, file });
            }
            _ => {}
        }
        Some(())
    })?;
    hint.credential_patterns = super::credential_patterns::detect(input);
    FormatLineage::from_ssh_config_files(
        format_snapshot_with_prefixes(files, hint, at, prefixes)?,
        SshConfigFiles { scopes },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_authorized_keys_require_unambiguous_declarations() {
        let server =
            detect("PermitRootLogin no\nAuthorizedKeysFile .ssh/authorized_keys %h/.ssh/keys\n")
                .unwrap();
        assert_eq!(server.format, Format::SshServerConfig);
        assert_eq!(
            server.credential_value_kinds,
            CredentialValueKind::Reference.into()
        );
        let disabled = detect("Match User fixture\nAuthorizedKeysFile none").unwrap();
        assert_eq!(disabled.format, Format::SshServerConfig);
        assert_eq!(
            disabled.credential_value_kinds,
            CredentialValueKinds::default()
        );
        for invalid in [
            "Port 22",
            "AuthorizedKeysFile none .ssh/keys",
            "AuthorizedKeysFile .ssh/keys none",
            "AuthorizedKeysFile .ssh/keys \"\"",
            "Host staging\nAuthorizedKeysFile .ssh/keys",
            "IdentityFile client\nAuthorizedKeysFile server",
            "AuthorizedKeysCommand /synthetic/program\nAuthorizedKeysFile .ssh/keys",
        ] {
            assert!(detect(invalid).is_none());
        }
    }

    #[test]
    fn client_file_options_contribute_only_reference_evidence() {
        let hint = detect(concat!(
            "# comment with IdentityFile ignored\r\n",
            "Include configs/*.conf\r\n",
            "Host staging !other\r\n",
            "  HostName staging.synthetic.invalid\r\n",
            "  iDENTITYfILE = \"~/.ssh/my key #1\" # trailing comment\r\n",
            "  IdentityFile \"=path with spaces\"\r\n",
            "  Match exec \"helper synthetic-only\"\r\n",
            "  CertificateFile ${PUBLIC_CERT}\r\n",
            "  UserKnownHostsFile ~/.ssh/known_hosts %d/.ssh/known_hosts_2\r\n",
        ))
        .unwrap();
        assert_eq!(hint.format, Format::SshClientConfig);
        assert!(hint.potential_credential_field);
        assert_eq!(
            hint.credential_value_kinds.iter().collect::<Vec<_>>(),
            [CredentialValueKind::Reference]
        );
        let disabled = detect(
            "Host staging\nIdentityFile none\nIdentityFile NONE\nUserKnownHostsFile ~/.ssh/known_hosts",
        )
        .unwrap();
        assert_eq!(disabled.format, Format::SshClientConfig);
        assert!(disabled.credential_value_kinds.is_empty());
        assert!(!disabled.potential_credential_field);
    }

    #[test]
    fn ambiguous_and_out_of_budget_fragments_fall_back() {
        for sample in [
            "# IdentityFile /synthetic/path",
            "Include conf.d/*",
            "HOST=synthetic\nHOSTNAME=example.invalid\nUSER=account",
            "PubkeyAuthentication yes\nPasswordAuthentication no",
            "IdentityFile",
            "IdentityFile =",
            "IdentityFile ==file",
            "IdentityFile one two",
            "IdentityFile \"\"",
            "IdentityFile \"unterminated",
            "IdentityFile \"file\"trailing",
            "IdentityFile 'unsupported quote'",
            "IdentityFile a\\ b",
            "IdentityFile a\rInterior",
            "IdentityFile one\nUnrecognizedOption value",
        ] {
            assert!(detect(sample).is_none(), "{sample:?}");
        }
        let max = "IdentityFile fake\n".repeat(MAX_DIRECTIVES);
        assert!(detect(&max).is_some());
        assert!(detect(&format!("{max}IdentityFile fake\n")).is_none());
        let max = " known_hosts".repeat(MAX_ARGUMENTS);
        assert!(detect(&format!("UserKnownHostsFile{max}")).is_some());
        assert!(detect(&format!("UserKnownHostsFile{max} extra")).is_none());
    }
}
