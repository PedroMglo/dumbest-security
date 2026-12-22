use super::{content_info, explicit_content, DATA};
use pkcs8::{
    der::{
        asn1::{AnyRef, ObjectIdentifier, OctetStringRef, SequenceRef},
        Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
    },
    AlgorithmIdentifierRef,
};

const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
const KEY_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const SHROUDED_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");
const CERT_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.3");
const CRL_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.4");
const SECRET_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.5");
const SAFE_CONTENTS_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.6");
const X509_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.1");
const MAX_BAGS: usize = 128;
const MAX_NESTING: u8 = 4;
const IMPLICIT_CIPHERTEXT: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(0),
};

/// Check a complete DER PFX with a data-wrapped AuthenticatedSafe. The
/// authenticated payload, bag values and digest are only inspected for framing.
pub(super) fn recognize(envelope: &SequenceRef) -> Option<()> {
    walk(
        envelope,
        |safe| safe_contents(safe, &mut |_, _| Some(())),
        || Some(()),
    )
}

/// Inventory public X.509 bags in DER data safes and count opaque encrypted safes.
/// Integrity and trust are left to separate evidence. Key bag payloads stay opaque.
pub(crate) fn public_inventory(input: &[u8]) -> Option<(Vec<&[u8]>, u16)> {
    if input.len() > crate::MAX_BUNDLE {
        return None;
    }
    let envelope = <&SequenceRef>::from_der(input).ok()?;
    let mut inventory = Vec::new();
    let mut remaining = MAX_BAGS;
    let mut encrypted = 0u16;
    walk(
        envelope,
        |safe| collect_certificates(safe, MAX_NESTING, &mut remaining, &mut inventory),
        || {
            encrypted = encrypted.checked_add(1)?;
            Some(())
        },
    )?;
    (!inventory.is_empty() || encrypted > 0).then_some((inventory, encrypted))
}

fn walk<'a>(
    envelope: &'a SequenceRef,
    mut plain: impl FnMut(&'a SequenceRef) -> Option<()>,
    mut encrypted: impl FnMut() -> Option<()>,
) -> Option<()> {
    let mut fields = SliceReader::new(envelope.as_bytes()).ok()?;
    if fields.decode::<u8>().ok()? != 3 {
        return None;
    }
    let (kind, content) = content_info(fields.decode().ok()?)?;
    if kind != DATA {
        return None;
    }
    if !fields.is_finished() {
        mac_data(fields.decode().ok()?)?;
    }
    fields.finish().ok()?;

    let safe = data_sequence(content)?;
    let mut contents = SliceReader::new(safe.as_bytes()).ok()?;
    if contents.is_finished() {
        return None;
    }
    while !contents.is_finished() {
        let (kind, value) = content_info(contents.decode().ok()?)?;
        match kind {
            DATA => plain(data_sequence(value)?)?,
            ENCRYPTED_DATA => {
                encrypted_contents(value.decode_as().ok()?)?;
                encrypted()?;
            }
            _ => return None,
        }
    }
    Some(())
}

fn data_sequence(content: AnyRef<'_>) -> Option<&SequenceRef> {
    let octets: &OctetStringRef = content.decode_as().ok()?;
    <&SequenceRef>::from_der(octets.as_bytes()).ok()
}

fn safe_contents<'a>(
    sequence: &'a SequenceRef,
    observe: &mut impl FnMut(ObjectIdentifier, AnyRef<'a>) -> Option<()>,
) -> Option<()> {
    let mut bags = SliceReader::new(sequence.as_bytes()).ok()?;
    while !bags.is_finished() {
        let bag: &SequenceRef = bags.decode().ok()?;
        let mut fields = SliceReader::new(bag.as_bytes()).ok()?;
        let kind = fields.decode::<ObjectIdentifier>().ok()?;
        let content = explicit_content(fields.decode().ok()?)?;
        if !fields.is_finished() {
            let attributes: AnyRef<'_> = fields.decode().ok()?;
            if attributes.tag() != Tag::Set {
                return None;
            }
        }
        fields.finish().ok()?;
        observe(kind, content)?;
    }
    Some(())
}

fn collect_certificates<'a>(
    safe: &'a SequenceRef,
    depth: u8,
    remaining: &mut usize,
    inventory: &mut Vec<&'a [u8]>,
) -> Option<()> {
    safe_contents(safe, &mut |kind, value| {
        *remaining = remaining.checked_sub(1)?;
        match kind {
            CERT_BAG => {
                let (kind, content) = content_info(value.decode_as().ok()?)?;
                if kind != X509_CERTIFICATE || inventory.len() == crate::MAX_ITEMS {
                    return None;
                }
                let certificate: &OctetStringRef = content.decode_as().ok()?;
                if certificate.is_empty() || certificate.as_bytes().len() > crate::MAX_DER {
                    return None;
                }
                inventory.push(certificate.as_bytes());
            }
            SAFE_CONTENTS_BAG => collect_certificates(
                value.decode_as().ok()?,
                depth.checked_sub(1)?,
                remaining,
                inventory,
            )?,
            KEY_BAG | SHROUDED_KEY_BAG | CRL_BAG | SECRET_BAG => {}
            _ => return None,
        }
        Some(())
    })
}

fn encrypted_contents(envelope: &SequenceRef) -> Option<()> {
    let mut fields = SliceReader::new(envelope.as_bytes()).ok()?;
    if fields.decode::<u8>().ok()? != 0 {
        return None;
    }
    let info: &SequenceRef = fields.decode().ok()?;
    fields.finish().ok()?;

    let mut fields = SliceReader::new(info.as_bytes()).ok()?;
    if fields.decode::<ObjectIdentifier>().ok()? != DATA {
        return None;
    }
    fields.decode::<AlgorithmIdentifierRef>().ok()?;
    let encrypted: AnyRef<'_> = fields.decode().ok()?;
    if encrypted.tag() != IMPLICIT_CIPHERTEXT || encrypted.value().is_empty() {
        return None;
    }
    fields.finish().ok()
}

fn mac_data(envelope: &SequenceRef) -> Option<()> {
    let mut fields = SliceReader::new(envelope.as_bytes()).ok()?;
    let digest_info: &SequenceRef = fields.decode().ok()?;
    let salt: &OctetStringRef = fields.decode().ok()?;
    if salt.is_empty() || (!fields.is_finished() && fields.decode::<u32>().ok()? == 0) {
        return None;
    }
    fields.finish().ok()?;

    let mut fields = SliceReader::new(digest_info.as_bytes()).ok()?;
    fields.decode::<AlgorithmIdentifierRef>().ok()?;
    let digest: &OctetStringRef = fields.decode().ok()?;
    if digest.is_empty() {
        return None;
    }
    fields.finish().ok()
}

#[cfg(test)]
mod tests {
    use super::super::recognize;
    use super::super::CONTEXT_ZERO;
    use super::{content_info, data_sequence, AnyRef, SequenceRef, SliceReader, DATA};
    use ds_domain::formats::Format;
    use pkcs8::der::{Decode, Encode, Reader, Tag};

    fn authenticated_safe(input: &[u8]) -> &SequenceRef {
        let pfx = <&SequenceRef>::from_der(input).unwrap();
        let mut fields = SliceReader::new(pfx.as_bytes()).unwrap();
        assert_eq!(fields.decode::<u8>().unwrap(), 3);
        let (kind, content) = content_info(fields.decode().unwrap()).unwrap();
        assert_eq!(kind, DATA);
        data_sequence(content).unwrap()
    }

    fn pfx_with_safes(sections: &[u8]) -> Vec<u8> {
        fn encode(value: &impl Encode) -> Vec<u8> {
            let mut output = vec![0; usize::try_from(value.encoded_len().unwrap()).unwrap()];
            value.encode_to_slice(&mut output).unwrap();
            output
        }

        let safe = encode(&AnyRef::new(Tag::Sequence, sections).unwrap());
        let octets = encode(&AnyRef::new(Tag::OctetString, &safe).unwrap());
        let content = encode(&AnyRef::new(CONTEXT_ZERO, &octets).unwrap());
        let wrapper = [encode(&DATA), content].concat();
        let fields = [
            encode(&3u8),
            encode(&AnyRef::new(Tag::Sequence, &wrapper).unwrap()),
        ]
        .concat();
        encode(&AnyRef::new(Tag::Sequence, &fields).unwrap())
    }

    #[test]
    fn recognizes_complete_encrypted_and_plain_pfx_framing() {
        let encrypted = include_bytes!("../../../../fixtures/synthetic-pkcs12-der-v1.bin");
        let plain = include_bytes!("../../../../fixtures/synthetic-pkcs12-plain-v1.bin");
        for sample in [encrypted.as_slice(), plain.as_slice()] {
            assert_eq!(recognize(sample), Some(Format::Pkcs12Der));
            for end in 0..sample.len() {
                assert_ne!(recognize(&sample[..end]), Some(Format::Pkcs12Der));
            }
            let mut trailing = sample.to_vec();
            trailing.push(0);
            assert_ne!(recognize(&trailing), Some(Format::Pkcs12Der));
        }

        let encrypted_data_oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06";
        let at = encrypted
            .windows(encrypted_data_oid.len())
            .position(|field| field == encrypted_data_oid)
            .unwrap();
        let mut wrong_oid = *encrypted;
        wrong_oid[at + encrypted_data_oid.len() - 1] = 2;
        assert_ne!(recognize(&wrong_oid), Some(Format::Pkcs12Der));
        let mut wrong_wrapper = *encrypted;
        wrong_wrapper[at + encrypted_data_oid.len()] = 0x80;
        assert_ne!(recognize(&wrong_wrapper), Some(Format::Pkcs12Der));
    }

    #[test]
    fn inventories_only_public_x509_bags_in_readable_safes() {
        let clear = include_bytes!("../../../../fixtures/synthetic-pkcs12-plain-v1.bin");
        let encrypted = include_bytes!("../../../../fixtures/synthetic-pkcs12-der-v1.bin");
        let (certificates, unread) = super::public_inventory(clear).unwrap();
        assert_eq!(certificates.len(), 1);
        assert_eq!(unread, 0);
        assert!(crate::parse(certificates[0]).is_ok());
        let inventory = crate::inspect_input(clear, 1_772_323_200).unwrap();
        assert_eq!(inventory.certificates.len(), 1);
        assert!(!inventory.trust_evaluated && !inventory.revocation_checked);
        let opaque = crate::inspect_input(encrypted, 1_772_323_200).unwrap();
        assert!(opaque.certificates.is_empty());
        assert_eq!(opaque.unread_encrypted_safes.unwrap().get(), 1);
        assert!(crate::decode_comparable_source(encrypted).is_err());
        for safes in [
            [clear.as_slice(), encrypted.as_slice()],
            [encrypted.as_slice(), clear.as_slice()],
        ] {
            let sections = safes
                .map(|input| authenticated_safe(input).as_bytes())
                .concat();
            let mixed = pfx_with_safes(&sections);
            assert_eq!(recognize(&mixed), Some(Format::Pkcs12Der));
            let (visible, unread) = super::public_inventory(&mixed).unwrap();
            assert_eq!(visible, certificates);
            assert_eq!(unread, 1);
            assert!(crate::decode_comparable_source(&mixed).is_err());
        }

        let oid = b"\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01";
        let mut wrong_bag = *clear;
        let start = wrong_bag
            .windows(oid.len())
            .position(|field| field == oid)
            .unwrap();
        wrong_bag[start + oid.len() - 1] = 2;
        assert_eq!(recognize(&wrong_bag), Some(Format::Pkcs12Der));
        assert!(super::public_inventory(&wrong_bag).is_none());
        assert!(crate::inspect_input(&wrong_bag, 1_772_323_200).is_err());
    }
}
