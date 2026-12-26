use pkcs8::der::asn1::{AnyRef, OctetStringRef};
use pkcs8::der::{self, Decode, Reader, SliceReader, Tag, TagNumber};

/// The decoded RFC 9881 ML-DSA-XX-PrivateKey, CHOICE
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MlDsaPrivateKey<'a> {
    /// `seed [0] IMPLICIT OCTET STRING (SIZE (32))`
    Seed(&'a [u8]),
    /// expandedKey OCTET STRING`
    Expanded(&'a [u8]),
    /// `both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }`
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

/// Parse the PKCS#8 `privateKey` OCTET STRING of an ML-DSA key.
pub(crate) fn parse_mldsa_private_key(input: &[u8]) -> Option<MlDsaPrivateKey<'_>> {
    let mut reader = SliceReader::new(input).ok()?;
    let key = match Tag::peek(&reader).ok()? {
        Tag::ContextSpecific {
            constructed: false,
            number: TagNumber(0),
        } => MlDsaPrivateKey::Seed(AnyRef::decode(&mut reader).ok()?.value()),
        Tag::OctetString => {
            MlDsaPrivateKey::Expanded(<&OctetStringRef>::decode(&mut reader).ok()?.as_bytes())
        }
        Tag::Sequence => reader
            .sequence(|r| {
                let seed = <&OctetStringRef>::decode(r)?.as_bytes();
                let expanded = <&OctetStringRef>::decode(r)?.as_bytes();
                Ok::<_, der::Error>(MlDsaPrivateKey::Both { seed, expanded })
            })
            .ok()?,
        _ => return None,
    };
    reader.finish().ok()?;
    Some(key)
}
