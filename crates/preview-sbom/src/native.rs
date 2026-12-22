use std::{collections::BTreeSet, io::Read, path::Path, process::Command};

use super::{inputs::read_input, sqlcipher, Result};

pub(super) fn require_sqlcipher_profile(path: &Path) -> Result<()> {
    let mut bytes = Vec::new();
    read_input(path, 64 * 1024 * 1024)?.read_to_end(&mut bytes)?;
    if !has_sqlcipher_profile(&bytes) {
        return Err("staged CLI lacks the required SQLCipher source ID or compile options".into());
    }
    Ok(())
}

fn has_sqlcipher_profile(bytes: &[u8]) -> bool {
    [sqlcipher::SOURCE_ID.as_bytes(), b"HAS_CODEC", b"OMIT_WAL"]
        .iter()
        .all(|marker| {
            bytes
                .windows(marker.len() + 1)
                .any(|value| value.ends_with(b"\0") && value.starts_with(marker))
        })
}

pub(super) fn needed(path: &Path) -> Result<BTreeSet<String>> {
    let output = Command::new("readelf")
        .arg("-dW")
        .arg("--")
        .arg(path)
        .env("LC_ALL", "C")
        .output()?;
    if !output.status.success() {
        return Err("could not inspect staged ELF dynamic dependencies".into());
    }
    parse_needed(std::str::from_utf8(&output.stdout)?)
}

fn parse_needed(table: &str) -> Result<BTreeSet<String>> {
    let mut libraries = BTreeSet::new();
    for line in table.lines() {
        if line.contains("(RPATH)") || line.contains("(RUNPATH)") {
            return Err("staged executable embeds an ELF library search path".into());
        }
        if line.contains("(NEEDED)") {
            let name = line
                .trim_end()
                .split_once('[')
                .and_then(|(_, tail)| tail.strip_suffix(']'))
                .filter(|name| {
                    !name.is_empty()
                        && name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'.' | b'_' | b'-' | b'+')
                        })
                })
                .ok_or("invalid ELF NEEDED library name")?;
            libraries.insert(name.to_owned());
        }
    }
    if libraries.is_empty() {
        return Err("staged executable has no recorded ELF dynamic dependencies".into());
    }
    Ok(libraries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_nul_terminated_native_source_and_options() {
        let marker = sqlcipher::SOURCE_ID.as_bytes();
        assert!(has_sqlcipher_profile(
            &[b"\x7fELF", marker, b"\0HAS_CODEC\0OMIT_WAL\0"].concat()
        ));
        assert!(!has_sqlcipher_profile(
            &[b"\x7fELF", marker, b"\0"].concat()
        ));
        assert!(!has_sqlcipher_profile(
            &[b"\x7fELF", marker, b"\0HAS_CODEC\0OMIT_WAL_OLD\0"].concat()
        ));
        assert!(!has_sqlcipher_profile(
            &[b"\x7fELF", marker, b"\0OMIT_WAL\0"].concat()
        ));
        assert!(!has_sqlcipher_profile(
            &[b"\x7fELF", marker, b"_OLD\0HAS_CODEC\0OMIT_WAL\0"].concat()
        ));
        assert!(!has_sqlcipher_profile(b"\x7fELF HAS_CODEC\0OMIT_WAL\0"));
    }

    #[test]
    fn accepts_sonames_and_rejects_embedded_loader_paths() {
        let elf = " 0x1 (NEEDED) Shared library: [libcrypto.so.3]\n";
        assert_eq!(
            parse_needed(elf).unwrap(),
            BTreeSet::from(["libcrypto.so.3".into()])
        );
        assert!(parse_needed(&format!(
            "{elf} 0x1d (RUNPATH) Library runpath: [/synthetic/lib]\n"
        ))
        .is_err());
        assert!(
            parse_needed(" 0x1 (NEEDED) Shared library: [/synthetic/libcrypto.so.3]\n").is_err()
        );
    }
}
