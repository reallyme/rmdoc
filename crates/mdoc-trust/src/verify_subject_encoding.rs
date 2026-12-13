// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::verify_signing_certificate::SigningCertificateProfile;
use crate::{CertificateDetailsError, CertificateDetailsErrorReason as Reason};
use ssi_x509::projections::{
    Asn1Class, CertificateProjections, EncodedNameAttribute, project_certificate,
};

const COMMON_NAME_OID: &[u8] = &[0x55, 4, 3];
const COUNTRY_NAME_OID: &[u8] = &[0x55, 4, 6];
const SUBJECT_SERIAL_NUMBER_OID: &[u8] = &[0x55, 4, 5];
const STATE_NAME_OID: &[u8] = &[0x55, 4, 8];
const LOCALITY_NAME_OID: &[u8] = &[0x55, 4, 7];
const ORGANIZATION_NAME_OID: &[u8] = &[0x55, 4, 10];
const ORGANIZATIONAL_UNIT_NAME_OID: &[u8] = &[0x55, 4, 11];
const GIVEN_NAME_OID: &[u8] = &[0x55, 4, 42];
const SURNAME_OID: &[u8] = &[0x55, 4, 4];
const PSEUDONYM_OID: &[u8] = &[0x55, 4, 65];
const STREET_ADDRESS_OID: &[u8] = &[0x55, 4, 9];
const POSTAL_CODE_OID: &[u8] = &[0x55, 4, 17];
const ORGANIZATION_IDENTIFIER_OID: &[u8] = &[0x55, 4, 97];
const COUNTRY_CODE_BYTES: usize = 2;
const UTF8_STRING_TAG: u32 = 12;
const PRINTABLE_STRING_TAG: u32 = 19;
const TELETEX_STRING_TAG: u32 = 20;
const UNIVERSAL_STRING_TAG: u32 = 28;
const BMP_STRING_TAG: u32 = 30;

// RFC 5280 Appendix A.1 and RFC 4519 §§2.24/2.34 identify the known
// DirectoryString schemas; ITU-T X.520(2016)6.4.4 covers organizationIdentifier.
// ISO selects encodings; SSI decodes their original
// values. Non-DirectoryString attributes must not inherit this encoding rule.
fn known_directory_string(oid: &[u8]) -> bool {
    [
        COMMON_NAME_OID,
        STATE_NAME_OID,
        LOCALITY_NAME_OID,
        ORGANIZATION_NAME_OID,
        ORGANIZATIONAL_UNIT_NAME_OID,
        GIVEN_NAME_OID,
        SURNAME_OID,
        PSEUDONYM_OID,
        STREET_ADDRESS_OID,
        POSTAL_CODE_OID,
        ORGANIZATION_IDENTIFIER_OID,
    ]
    .contains(&oid)
}

pub(crate) fn has_common_name(der: &[u8], profile: &SigningCertificateProfile) -> bool {
    let Ok(view) = project_certificate(der) else {
        return false;
    };
    view.subject()
        .rdns()
        .iter()
        .flat_map(|rdn| rdn.attributes())
        .any(|attribute| {
            if attribute.oid().content() != COMMON_NAME_OID {
                return false;
            }
            let encoding = attribute.value().encoding();
            let allowed = match profile {
                SigningCertificateProfile::DocumentSigner => {
                    matches!(encoding.tag_number, UTF8_STRING_TAG | PRINTABLE_STRING_TAG)
                }
                SigningCertificateProfile::Reader => matches!(
                    encoding.tag_number,
                    UTF8_STRING_TAG
                        | PRINTABLE_STRING_TAG
                        | TELETEX_STRING_TAG
                        | UNIVERSAL_STRING_TAG
                        | BMP_STRING_TAG
                ),
            };
            encoding.class == Asn1Class::Universal
                && !encoding.constructed
                && allowed
                && attribute
                    .decoded()
                    .text()
                    .is_some_and(|text| !text.is_empty())
        })
}

fn printable(attribute: &EncodedNameAttribute<'_>) -> bool {
    let encoding = attribute.value().encoding();
    encoding.class == Asn1Class::Universal
        && !encoding.constructed
        && encoding.tag_number == PRINTABLE_STRING_TAG
}

// 2021 / DIS B.1.4 Table B.3 fixes countryName and subject
// serialNumber to PrintableString, and other DirectoryString values to UTF8 or
// PrintableString. These are checks on SSI's original parsed identifiers, not a
// second DER/string decoder. Reader Table B.6 has no corresponding mDL restriction.
pub(crate) fn verify_signer_subject(
    view: &CertificateProjections<'_>,
) -> Result<(), CertificateDetailsError> {
    let mut country_seen = false;
    for attribute in view
        .subject()
        .rdns()
        .iter()
        .flat_map(|rdn| rdn.attributes())
    {
        let oid = attribute.oid().content();
        let encoding = attribute.value().encoding();
        if known_directory_string(oid) {
            if encoding.class != Asn1Class::Universal
                || encoding.constructed
                || !matches!(encoding.tag_number, UTF8_STRING_TAG | PRINTABLE_STRING_TAG)
            {
                return Err(Reason::SubjectEncoding.into());
            }
            if attribute.decoded().text().is_none_or(str::is_empty) {
                return Err(Reason::SubjectValue.into());
            }
        }
        if matches!(
            encoding.tag_number,
            TELETEX_STRING_TAG | UNIVERSAL_STRING_TAG | BMP_STRING_TAG
        ) && encoding.class == Asn1Class::Universal
        {
            return Err(Reason::SubjectEncoding.into());
        }
        if oid == COUNTRY_NAME_OID {
            if !printable(attribute) {
                return Err(Reason::SubjectEncoding.into());
            }
            let text = attribute.decoded().text().ok_or(Reason::SubjectValue)?;
            if country_seen
                || text.len() != COUNTRY_CODE_BYTES
                || !text.bytes().all(|byte| byte.is_ascii_uppercase())
            {
                return Err(Reason::SubjectValue.into());
            }
            country_seen = true;
        } else if oid == SUBJECT_SERIAL_NUMBER_OID && !printable(attribute) {
            return Err(Reason::SubjectEncoding.into());
        }
    }
    if !country_seen {
        return Err(Reason::SubjectValue.into());
    }
    Ok(())
}

// Table B.6 requires a commonName. Its names retain RFC 5280 DirectoryString
// forms; a valid CN must not hide another malformed known name attribute.
pub(crate) fn verify_reader_subject(
    view: &CertificateProjections<'_>,
) -> Result<(), CertificateDetailsError> {
    let mut found = false;
    for attribute in view
        .subject()
        .rdns()
        .iter()
        .flat_map(|rdn| rdn.attributes())
    {
        let oid = attribute.oid().content();
        if !known_directory_string(oid) {
            continue;
        }
        let encoding = attribute.value().encoding();
        if encoding.class != Asn1Class::Universal
            || encoding.constructed
            || !matches!(
                encoding.tag_number,
                UTF8_STRING_TAG
                    | PRINTABLE_STRING_TAG
                    | TELETEX_STRING_TAG
                    | UNIVERSAL_STRING_TAG
                    | BMP_STRING_TAG
            )
        {
            return Err(Reason::SubjectEncoding.into());
        }
        if attribute.decoded().text().is_none_or(str::is_empty) {
            return Err(Reason::SubjectValue.into());
        }
        found |= oid == COMMON_NAME_OID;
    }
    if !found {
        return Err(Reason::SubjectValue.into());
    }
    Ok(())
}
