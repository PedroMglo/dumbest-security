use super::{decode_credential_bytes, Format, MAX_INPUT};
use data_encoding::BASE64;
use zeroize::Zeroizing;

const VERSION_LINE: &[u8] = b"age-encryption.org/v1\n";
const ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const ARMOR_END: &[u8] = b"-----END AGE ENCRYPTED FILE-----";
const LINE_WIDTH: usize = 64;

pub(super) fn detect(input: &[u8], prefix_only: bool) -> Option<Format> {
    if input.len() > MAX_INPUT {
        return None;
    }
    if binary_envelope(input).is_some() {
        return Some(Format::AgeHeader);
    }
    armored_envelope(input, prefix_only).map(|()| Format::AgeArmor)
}

fn take_line<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let end = input.iter().position(|&byte| byte == b'\n')?;
    let line = &input[..end];
    *input = &input[end + 1..];
    Some(line)
}

fn base64_digit(&byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')
}

fn binary_envelope(input: &[u8]) -> Option<()> {
    let mut remaining = input.strip_prefix(VERSION_LINE)?;
    let mut line = take_line(&mut remaining)?;
    loop {
        let arguments = line.strip_prefix(b"-> ")?;
        if !arguments
            .split(|&byte| byte == b' ')
            .all(|token| !token.is_empty() && token.iter().all(|byte| (0x21..=0x7e).contains(byte)))
        {
            return None;
        }
        loop {
            let body = take_line(&mut remaining)?;
            if body.len() > LINE_WIDTH || !body.iter().all(base64_digit) {
                return None;
            }
            if body.len() < LINE_WIDTH {
                if body.len() % 4 == 1 {
                    return None;
                }
                break;
            }
        }
        line = take_line(&mut remaining)?;
        if let Some(tag) = line.strip_prefix(b"--- ") {
            // Framing only: a v1 payload needs room for its nonce and at least one tag.
            return (tag.len() == 43 && tag.iter().all(base64_digit) && remaining.len() >= 32)
                .then_some(());
        }
    }
}

fn without_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn armored_envelope(input: &[u8], prefix_only: bool) -> Option<()> {
    let mut remaining = input.trim_ascii_start();
    if !remaining.starts_with(ARMOR_BEGIN) || without_cr(take_line(&mut remaining)?) != ARMOR_BEGIN
    {
        return None;
    }

    let mut encoded = Zeroizing::new(Vec::new());
    let mut last_body_line = false;
    loop {
        let Some(line) = take_line(&mut remaining) else {
            if prefix_only || remaining == ARMOR_END {
                break;
            }
            return None;
        };
        let line = without_cr(line);
        if line == ARMOR_END {
            if !remaining.trim_ascii().is_empty() {
                return None;
            }
            break;
        }
        if last_body_line
            || line.is_empty()
            || line.len() > LINE_WIDTH
            || !line.len().is_multiple_of(4)
        {
            return None;
        }
        last_body_line = line.len() < LINE_WIDTH || line.ends_with(b"=");
        encoded.extend_from_slice(line);
    }

    let encoded = std::str::from_utf8(&encoded).ok()?;
    let binary = decode_credential_bytes(&BASE64, encoded)?;
    binary_envelope(&binary)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOOTER: &[u8] = b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";

    fn envelope(recipients: &[u8]) -> Vec<u8> {
        [VERSION_LINE, recipients, FOOTER, &[0; 32]].concat()
    }

    fn armor(input: &[u8], newline: &[u8]) -> Vec<u8> {
        let mut output = [ARMOR_BEGIN, newline].concat();
        for line in BASE64.encode(input).as_bytes().chunks(LINE_WIDTH) {
            output.extend_from_slice(line);
            output.extend_from_slice(newline);
        }
        output.extend_from_slice(ARMOR_END);
        output
    }

    #[test]
    fn binary_requires_a_complete_v1_header_and_space_for_the_payload() {
        let recipients = [
            b"-> synthetic/example ARG\n".as_slice(),
            &[b'A'; LINE_WIDTH],
            b"\n\n-> second-recipient\nYQ\n",
        ]
        .concat();
        let binary = envelope(&recipients);
        assert_eq!(detect(&binary, false), Some(Format::AgeHeader));
        assert_eq!(detect(&binary, true), Some(Format::AgeHeader));
        assert_eq!(detect(&binary[..binary.len() - 1], true), None);

        for recipients in [
            b"".as_slice(),
            b"-> \n\n",
            b"-> example  arg\n\n",
            b"-> example\nY\n",
            b"-> example\nYQ==\n",
        ] {
            assert_eq!(detect(&envelope(recipients), false), None);
        }
        let mut wrong_version = binary;
        wrong_version[VERSION_LINE.len() - 2] = b'2';
        assert_eq!(detect(&wrong_version, false), None);
    }

    #[test]
    fn armor_requires_a_single_block_with_inner_age_framing() {
        let binary = envelope(b"-> example\n\n");
        for newline in [b"\n".as_slice(), b"\r\n"] {
            let armored = armor(&binary, newline);
            assert_eq!(detect(&armored, false), Some(Format::AgeArmor));
            let surrounded = [b"\n\t ", armored.as_slice(), newline, b" \t\n"].concat();
            assert_eq!(detect(&surrounded, false), Some(Format::AgeArmor));
            let extra = [armored.as_slice(), newline, b"extra"].concat();
            assert_eq!(detect(&extra, false), None);
            assert_eq!(detect(&extra, true), None);
        }
        let wrong_payload = armor(b"synthetic data", b"\n");
        assert_eq!(detect(&wrong_payload, false), None);
        let label_only = [ARMOR_BEGIN, b"\n", ARMOR_END].concat();
        assert_eq!(detect(&label_only, true), None);
    }

    #[test]
    fn prefix_can_end_mid_armor_line_after_the_decoded_header() {
        let mut binary = envelope(b"-> example\n\n");
        binary.resize(MAX_INPUT, 0);
        let armored = armor(&binary, b"\n");
        let prefix = &armored[..MAX_INPUT];
        assert_ne!(prefix.last(), Some(&b'\n'));
        assert_eq!(detect(prefix, true), Some(Format::AgeArmor));
        assert_eq!(detect(prefix, false), None);
        assert_eq!(detect(&armored, true), None);
        assert_eq!(
            detect(&armored[..ARMOR_BEGIN.len() + 1 + LINE_WIDTH], true),
            None
        );
    }
}
