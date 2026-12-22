//! Structural OpenSSH certificate recognition and redacted observations.
use super::{for_each_record, wire_field, KeyIndex, BASE64};
use ds_domain::ssh::{
    certificate::{CertificateGroup, CertificateKind},
    Algorithm, SshSnapshot, MAX_RECORDS,
};
use ssh_key::Certificate;

/// Recognize a complete sample of certificate records with matching text and wire types.
pub fn recognize_text_certificates(text: &str) -> bool {
    for_each_record(text, |_, line| read_record(line).map(|_| ())).is_some_and(|count| count != 0)
}

pub(super) fn inventory<'a>(
    samples: impl Iterator<Item = &'a [u8]>,
    at: &str,
) -> Option<(SshSnapshot, Vec<Vec<u16>>)> {
    let mut index = KeyIndex::default();
    let mut groups = Vec::new();
    let mut entries = Vec::new();
    let mut files = Vec::new();
    for bytes in samples {
        let mut lines = Vec::new();
        if for_each_record(std::str::from_utf8(bytes).ok()?, |line, record| {
            if entries.len() == MAX_RECORDS {
                return None;
            }
            let (blob, metadata) = read_record(record)?;
            let entry = index.observe(blob)?;
            if usize::from(entry) == groups.len() {
                groups.push(metadata);
            }
            lines.push(u16::try_from(line).ok()?);
            entries.push(entry);
            Some(())
        })? == 0
        {
            return None;
        }
        files.push(lines);
    }
    Some((SshSnapshot::certificates(at, groups, entries)?, files))
}

fn read_record(line: &str) -> Option<(Vec<u8>, CertificateGroup)> {
    let mut fields = line.split_ascii_whitespace();
    let name = fields.next()?;
    let algorithm = match name {
        "ssh-ed25519-cert-v01@openssh.com" => Algorithm::Ed25519,
        "ssh-rsa-cert-v01@openssh.com"
        | "rsa-sha2-256-cert-v01@openssh.com"
        | "rsa-sha2-512-cert-v01@openssh.com" => Algorithm::Rsa,
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => Algorithm::EcdsaP256,
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => Algorithm::EcdsaP384,
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" => Algorithm::EcdsaP521,
        "sk-ssh-ed25519-cert-v01@openssh.com" => Algorithm::FidoEd25519,
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => Algorithm::FidoEcdsaP256,
        _ => return None,
    };
    let encoded = fields.next()?;
    let bytes = BASE64.decode(encoded.as_bytes()).ok()?;
    if BASE64.encode(&bytes) != encoded || wire_field(&mut bytes.as_slice())? != name.as_bytes() {
        return None;
    }
    let certificate = Certificate::from_bytes(&bytes).ok()?;
    let kind = if certificate.cert_type().is_host() {
        CertificateKind::Host
    } else {
        CertificateKind::User
    };
    Some((
        bytes,
        CertificateGroup {
            algorithm,
            kind,
            valid_after: certificate.valid_after(),
            valid_before: certificate.valid_before(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../../fixtures/ssh-certificates-v1.txt");

    #[test]
    fn recognizes_bounded_user_and_host_certificate_records() {
        assert!(recognize_text_certificates(FIXTURE));
        let line = FIXTURE.lines().nth(1).unwrap();
        assert!(recognize_text_certificates(&format!(
            "# fixture\r\n\t{line}\r\n"
        )));
        assert!(recognize_text_certificates(
            &format!("{line}\n").repeat(super::super::MAX_RECORDS)
        ));
        assert!(!recognize_text_certificates(
            &format!("{line}\n").repeat(super::super::MAX_RECORDS + 1)
        ));
        assert!(!recognize_text_certificates(&format!(
            "{line} {}",
            "x".repeat(super::super::MAX_LINE)
        )));
        assert!(!recognize_text_certificates("# certificates\n\t\n"));
    }

    #[test]
    fn refuses_truncated_mismatched_and_mixed_records() {
        let line = FIXTURE.lines().nth(1).unwrap();
        let mut fields = line.split_ascii_whitespace();
        let name = fields.next().unwrap();
        let bytes = BASE64.decode(fields.next().unwrap().as_bytes()).unwrap();
        let frame = |blob: &[u8]| format!("{name} {}", BASE64.encode(blob));
        for prefix in 0..bytes.len() {
            assert!(
                !recognize_text_certificates(&frame(&bytes[..prefix])),
                "{prefix}"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(!recognize_text_certificates(&frame(&extra)));
        let mut invalid_length = bytes;
        let nonce_length = 4 + name.len();
        invalid_length[nonce_length..nonce_length + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!recognize_text_certificates(&frame(&invalid_length)));
        assert!(!recognize_text_certificates(&line.replacen(
            name,
            "ssh-rsa-cert-v01@openssh.com",
            1
        )));
        assert!(!recognize_text_certificates(&line.replacen(
            name,
            "ssh-ed25519",
            1
        )));
        assert!(!recognize_text_certificates(&format!(
            "{line}\ncredential=synthetic"
        )));
    }
}
