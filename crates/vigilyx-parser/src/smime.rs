//! Read the CMS ContentInfo/SignedData fields that identify the encapsulated MIME
//! entity (RFC 5652 §§3, 5.1–5.2). Inspection never authenticates a signer.
//! Borrow primitive payloads in place and leave unsupported encodings opaque.
use std::borrow::Cow;

use asn1_rs::{Any, Class, FromBer, Header, Oid, Tag, oid};

#[derive(Debug, PartialEq)]
pub enum SmimePayload<'a> {
    SignedMime(Cow<'a, [u8]>),
    DetachedSignature,
    Encrypted,
    Unreadable,
}

fn take<'a>(input: &mut &'a [u8], class: Class, tag: Tag, constructed: bool) -> Option<&'a [u8]> {
    let (rest, field) = Any::from_ber(input).ok()?;
    if field.class() != class || field.tag() != tag || field.header.constructed() != constructed {
        return None;
    }
    *input = rest;
    Some(field.data)
}

fn single(mut input: &[u8], class: Class, tag: Tag, constructed: bool) -> Option<&[u8]> {
    let value = take(&mut input, class, tag, constructed)?;
    input.is_empty().then_some(value)
}

// Read only two short headers when the attachment is unrelated (e.g. an X.509 certificate).
fn content_type(data: &[u8]) -> Option<Oid<'_>> {
    if data.first() != Some(&0x30) {
        return None;
    }
    let (fields, _) = Header::from_ber(data).ok()?;
    let (_, oid) = Oid::from_ber(fields).ok()?;
    (oid.starts_with(&oid!(1.2.840.113549.1.7)) || oid.starts_with(&oid!(1.2.840.113549.1.9.16.1)))
        .then_some(oid)
}

pub(crate) fn is_cms(data: &[u8]) -> bool {
    content_type(data).is_some()
}

fn mime_octets(encoded: &[u8]) -> Option<Cow<'_, [u8]>> {
    let (rest, octets) = Any::from_ber(encoded).ok()?;
    if !rest.is_empty() || octets.class() != Class::Universal || octets.tag() != Tag::OctetString {
        return None;
    }
    if octets.header.is_primitive() {
        return Some(Cow::Borrowed(octets.data));
    }
    // Streaming BER writers split MIME data into primitive OCTET STRINGs.
    // Bound per-chunk work as well as the total bytes (already admitted by the
    // caller's attachment budget). Deeper/unsupported forms remain opaque.
    let mut fields = octets.data;
    let mut joined = Vec::with_capacity(fields.len());
    for _ in 0..8192 {
        if fields.is_empty() {
            break;
        }
        joined.extend_from_slice(take(
            &mut fields,
            Class::Universal,
            Tag::OctetString,
            false,
        )?);
    }
    fields.is_empty().then_some(Cow::Owned(joined))
}

fn signed_content(data: &[u8], signature: bool) -> Option<SmimePayload<'_>> {
    // A binary MIME part may include its transport line ending. Any other
    // trailing bytes mean some content is outside this envelope.
    let mut input = data;
    let mut outer = take(&mut input, Class::Universal, Tag::Sequence, true)?;
    if !matches!(input, b"" | b"\r\n" | b"\n") {
        return None;
    }
    take(&mut outer, Class::Universal, Tag::Oid, false)?;
    let explicit = single(outer, Class::ContextSpecific, Tag(0), true)?;
    let mut signed = single(explicit, Class::Universal, Tag::Sequence, true)?;
    take(&mut signed, Class::Universal, Tag::Integer, false)?;
    take(&mut signed, Class::Universal, Tag::Set, true)?;
    let mut encapsulated = take(&mut signed, Class::Universal, Tag::Sequence, true)?;
    // Certificates and CRLs are optional. SignerInfos is the final field.
    for tag in [0, 1] {
        if signed.first() == Some(&(0xa0 + tag)) {
            take(
                &mut signed,
                Class::ContextSpecific,
                Tag(u32::from(tag)),
                true,
            )?;
        }
    }
    if single(signed, Class::Universal, Tag::Set, true)?.is_empty() {
        return None;
    }
    let oid = take(&mut encapsulated, Class::Universal, Tag::Oid, false)?;
    if oid != oid!(1.2.840.113549.1.7.1).as_bytes() {
        return None;
    }
    if encapsulated.is_empty() {
        return signature.then_some(SmimePayload::DetachedSignature);
    }
    let explicit = single(encapsulated, Class::ContextSpecific, Tag(0), true)?;
    mime_octets(explicit).map(SmimePayload::SignedMime)
}

pub fn inspect<'a>(data: &'a [u8], filename: &str, media_type: &str) -> Option<SmimePayload<'a>> {
    let ext = filename.rsplit_once('.').map_or("", |(_, ext)| ext);
    let signature = ext.eq_ignore_ascii_case("p7s")
        || [
            "application/pkcs7-signature",
            "application/x-pkcs7-signature",
        ]
        .iter()
        .any(|ty| media_type.eq_ignore_ascii_case(ty));
    let declared = signature
        || ["p7m", "p7z", "p7c"]
            .iter()
            .any(|v| ext.eq_ignore_ascii_case(v))
        || [
            "application/pkcs7-mime",
            "application/x-pkcs7-mime",
            "application/cms",
        ]
        .iter()
        .any(|ty| media_type.eq_ignore_ascii_case(ty));
    let Some(oid) = content_type(data) else {
        return declared.then_some(SmimePayload::Unreadable);
    };
    Some(if oid == oid!(1.2.840.113549.1.7.2) {
        signed_content(data, signature).unwrap_or(SmimePayload::Unreadable)
    } else if oid == oid!(1.2.840.113549.1.7.3)
        || oid == oid!(1.2.840.113549.1.7.6)
        || oid == oid!(1.2.840.113549.1.9.16.1.23)
    {
        SmimePayload::Encrypted
    } else {
        SmimePayload::Unreadable
    })
}
