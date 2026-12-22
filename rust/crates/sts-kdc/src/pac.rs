// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Privilege Attribute Certificate ([MS-PAC]): `kerberos/krb5_pac.js`,
//! except its claims half, which is [`crate::claims`].
//!
//! **It has up to four signatures, and the order they are made in is the
//! rule**: the ticket signature (over the EncTicketPart with this PAC's
//! ad-data replaced by one zero byte), the extended KDC signature (over the
//! whole PAC, the later two still zero), the server signature (over the
//! whole PAC, those two still zero), and the KDC signature (over the server
//! signature ALONE). A verifier zeroes again what was still zero then. All
//! four use key usage 17. A service can check only the one its own key
//! made; the reader names the rest as unverifiable for want of a key rather
//! than reducing four facts to one.
//!
//! **A PAC that was re-signed keeps every content buffer byte for byte**
//! ([`resign_pac`]): the target realm's KDC has no copy of the account, and
//! a rebuild would silently drop what it cannot restate. SID filtering is
//! NOT applied here; it is `crate::trusts`' and the KDC's.

use serde::Serialize;
use sts_kerberos::asn1;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{
    enc_authorization_data, read_authorization_data, AuthorizationEntry,
    EncryptionKey,
};
use sts_kerberos::Krb5Result;

use crate::claims::{
    encode_claims_set_metadata, parse_claims_info, ClaimsInfo, ClaimsSpec,
};
use crate::hex;
use crate::ndr::{
    self, refuse, FileTime, FileTimeSpec, MarshallingHeaders, Reader, Sid,
    WideString, Writer,
};

/// The authorization-data types this module walks through or names.
pub mod ad_type {
    pub const IF_RELEVANT: i64 = 1;
    pub const KDC_ISSUED: i64 = 4;
    pub const AND_OR: i64 = 5;
    pub const MANDATORY_FOR_KDC: i64 = 8;
    pub const WIN2K_PAC: i64 = 128;
    pub const ETYPE_NEGOTIATION: i64 = 129;
    pub const TOKEN_RESTRICTIONS: i64 = 141;
    pub const LOCAL: i64 = 142;
    pub const AP_OPTIONS: i64 = 143;
    pub const SERVICE_TARGET: i64 = 144;
}

/// Node's `adTypeName()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ad_type_name(t: i64) -> String {
    let name = match t {
        1 => "AD-IF-RELEVANT",
        4 => "AD-KDCIssued",
        5 => "AD-AND-OR",
        8 => "AD-MANDATORY-FOR-KDC",
        128 => "AD-WIN2K-PAC",
        129 => "AD-ETYPE-NEGOTIATION",
        141 => "KERB-AD-RESTRICTION-ENTRY",
        142 => "KERB-LOCAL",
        143 => "KERB-AP-OPTIONS",
        144 => "KERB-SERVICE-TARGET",
        t => return format!("ad-type {}", t),
    };
    name.to_string()
}

/// PAC_INFO_BUFFER ulType values, [MS-PAC] section 2.4.
pub mod buffer_type {
    pub const LOGON_INFO: u32 = 1;
    pub const CREDENTIALS_INFO: u32 = 2;
    pub const SERVER_CHECKSUM: u32 = 6;
    pub const KDC_CHECKSUM: u32 = 7;
    pub const CLIENT_INFO: u32 = 10;
    pub const DELEGATION_INFO: u32 = 11;
    pub const UPN_DNS_INFO: u32 = 12;
    pub const CLIENT_CLAIMS: u32 = 13;
    pub const DEVICE_INFO: u32 = 14;
    pub const DEVICE_CLAIMS: u32 = 15;
    pub const TICKET_CHECKSUM: u32 = 16;
    pub const ATTRIBUTES_INFO: u32 = 17;
    pub const REQUESTOR_SID: u32 = 18;
    pub const EXTENDED_KDC_CHECKSUM: u32 = 19;
    pub const REQUESTOR_GUID: u32 = 20;
}

use buffer_type as bt;

/// Node's `bufferTypeName()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn buffer_type_name(t: u32) -> String {
    let name = match t {
        1 => "Logon information (KERB_VALIDATION_INFO)",
        2 => "Credentials information (PAC_CREDENTIAL_INFO)",
        6 => "Server checksum",
        7 => "KDC checksum",
        10 => "Client name and ticket information (PAC_CLIENT_INFO)",
        11 => "Constrained delegation information (S4U_DELEGATION_INFO)",
        12 => "UPN and DNS information (UPN_DNS_INFO)",
        13 => "Client claims information (PAC_CLIENT_CLAIMS_INFO)",
        14 => "Device information (PAC_DEVICE_INFO)",
        15 => "Device claims information (PAC_DEVICE_CLAIMS_INFO)",
        16 => "Ticket checksum",
        17 => "PAC attributes (PAC_ATTRIBUTES_INFO)",
        18 => "PAC requestor SID (PAC_REQUESTOR_SID)",
        19 => "Extended KDC checksum",
        20 => "PAC requestor GUID",
        t => return format!("unknown buffer type {}", t),
    };
    name.to_string()
}

/// The signature buffers in the order they are GENERATED.
pub const SIGNATURE_TYPES_IN_GENERATION_ORDER: [u32; 4] = [
    bt::TICKET_CHECKSUM,
    bt::EXTENDED_KDC_CHECKSUM,
    bt::SERVER_CHECKSUM,
    bt::KDC_CHECKSUM,
];

/// Node's `isSignatureBuffer()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_signature_buffer(t: u32) -> bool {
    SIGNATURE_TYPES_IN_GENERATION_ORDER.contains(&t)
}

/// The key usage of every PAC signature: KERB_NON_KERB_CKSUM_SALT.
pub const KERB_NON_KERB_CKSUM_SALT: u32 = 17;

/// More buffers than this is not a PAC.
pub const MAX_BUFFERS: u32 = 64;

/// The enctype a SignatureType belongs to: Node's
/// `profileForSignatureType()`. 19 and 20 are not Windows', and are here
/// because this KDC can be driven with AES-SHA2.
#[tracing::instrument(level = "debug", skip_all)]
pub fn profile_for_signature_type(t: i32) -> Krb5Result<&'static Enctype> {
    let etype = match t {
        -138 => 23,
        15 => 17,
        16 => 18,
        19 => 19,
        20 => 20,
        t => {
            return refuse(format!(
                "krb5: PAC signature type {} is not one this code can \
                 compute ([MS-PAC] section 2.8 defines -138, 15 and 16)",
                t
            ));
        }
    };
    Enctype::by_id(etype)
}

/// Node's `signatureTypeName()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signature_type_name(t: i32) -> String {
    let name = match t {
        -138 => "KERB_CHECKSUM_HMAC_MD5",
        15 => "HMAC_SHA1_96_AES128",
        16 => "HMAC_SHA1_96_AES256",
        19 => "HMAC_SHA256_128_AES128 (not a Windows signature type)",
        20 => "HMAC_SHA384_192_AES256 (not a Windows signature type)",
        t => return format!("signature type {}", t),
    };
    name.to_string()
}

/// A bit and its name.
type Flags = &'static [(u32, &'static str)];

/// The five SE_GROUP_* attributes [MS-PAC] section 2.2.1 defines. RESOURCE
/// is 0x20000000, not the 0x10 that counting its diagram from the left
/// suggests.
const GROUP_ATTRIBUTES: Flags = &[
    (0x0000_0001, "MANDATORY"),
    (0x0000_0002, "ENABLED_BY_DEFAULT"),
    (0x0000_0004, "ENABLED"),
    (0x0000_0008, "OWNER"),
    (0x2000_0000, "RESOURCE (domain-local)"),
];

/// The other SE_GROUP_* values: real in an access token, not permitted in a
/// PAC, so one appearing here is a finding.
const GROUP_ATTRIBUTES_OUTSIDE_MS_PAC: Flags = &[
    (0x0000_0010, "USE_FOR_DENY_ONLY"),
    (0x0000_0020, "INTEGRITY"),
    (0x0000_0040, "INTEGRITY_ENABLED"),
    (0xC000_0000, "LOGON_ID"),
];

/// UserAccountControl, [MS-SAMR] section 2.2.1.13's — NOT the LDAP
/// attribute's bits, which share the names and none of the values.
const USER_ACCOUNT_CONTROL: Flags = &[
    (0x0000_0001, "ACCOUNT_DISABLED"),
    (0x0000_0002, "HOME_DIRECTORY_REQUIRED"),
    (0x0000_0004, "PASSWORD_NOT_REQUIRED"),
    (0x0000_0008, "TEMP_DUPLICATE_ACCOUNT"),
    (0x0000_0010, "NORMAL_ACCOUNT"),
    (0x0000_0020, "MNS_LOGON_ACCOUNT"),
    (0x0000_0040, "INTERDOMAIN_TRUST_ACCOUNT"),
    (0x0000_0080, "WORKSTATION_TRUST_ACCOUNT"),
    (0x0000_0100, "SERVER_TRUST_ACCOUNT"),
    (0x0000_0200, "DONT_EXPIRE_PASSWORD"),
    (0x0000_0400, "ACCOUNT_AUTO_LOCKED"),
    (0x0000_0800, "ENCRYPTED_TEXT_PASSWORD_ALLOWED"),
    (0x0000_1000, "SMARTCARD_REQUIRED"),
    (0x0000_2000, "TRUSTED_FOR_DELEGATION"),
    (0x0000_4000, "NOT_DELEGATED"),
    (0x0000_8000, "USE_DES_KEY_ONLY"),
    (0x0001_0000, "DONT_REQUIRE_PREAUTH"),
    (0x0002_0000, "PASSWORD_EXPIRED"),
    (0x0004_0000, "TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"),
    (0x0008_0000, "NO_AUTH_DATA_REQUIRED"),
    (0x0010_0000, "PARTIAL_SECRETS_ACCOUNT"),
    (0x0020_0000, "USE_AES_KEYS"),
];

/// UserFlags, lettered as [MS-PAC] section 2.5 letters them. Only D and H
/// mean anything to Kerberos; the rest are NTLM's and must be zero.
const USER_FLAGS: Flags = &[
    (0x0000_0001, "A GUEST (NTLM only)"),
    (0x0000_0002, "B NO_ENCRYPTION (NTLM only)"),
    (0x0000_0008, "C LANMAN_KEY (NTLM only)"),
    (0x0000_0020, "D EXTRA_SIDS"),
    (0x0000_0040, "E SUB_AUTH (NTLM only)"),
    (0x0000_0080, "F MACHINE_ACCOUNT (NTLM only)"),
    (0x0000_0100, "G DC_NTLM2 (NTLM only)"),
    (0x0000_0200, "H RESOURCE_GROUPS"),
    (0x0000_0400, "I PROFILE_PATH (NTLM only)"),
    (0x0000_0800, "J NTLMV2 (NTLM only)"),
    (0x0000_1000, "K LMV2 (NTLM only)"),
    (0x0000_2000, "L LMV2_NTLMV2 (NTLM only)"),
];

pub const USER_FLAG_EXTRA_SIDS: u32 = 0x20;
pub const USER_FLAG_RESOURCE_GROUPS: u32 = 0x200;

/// PAC_ATTRIBUTES_INFO's two flags.
pub const PAC_WAS_REQUESTED: u32 = 1;
pub const PAC_WAS_GIVEN_IMPLICITLY: u32 = 2;

const PAC_ATTRIBUTE_FLAGS: Flags = &[
    (PAC_WAS_REQUESTED, "PAC_WAS_REQUESTED"),
    (PAC_WAS_GIVEN_IMPLICITLY, "PAC_WAS_GIVEN_IMPLICITLY"),
];

const UPN_DNS_FLAG_NO_UPN_ATTRIBUTE: u32 = 1;
const UPN_DNS_FLAG_EXTENDED: u32 = 2;

fn flag_names(table: Flags, value: u32) -> Vec<String> {
    table
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| (*name).to_string())
        .collect()
}

fn unknown_flag_bits(table: Flags, value: u32) -> u32 {
    value & !table.iter().fold(0, |known, (bit, _)| known | bit)
}

/// Node's `groupAttributeNames()`. The bits outside [MS-PAC] match on the
/// WHOLE mask, because LOGON_ID is two of them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn group_attribute_names(value: u32) -> Vec<String> {
    let mut names = flag_names(GROUP_ATTRIBUTES, value);
    for (mask, name) in GROUP_ATTRIBUTES_OUTSIDE_MS_PAC {
        if value & mask == *mask {
            names.push(format!(
                "{} (not permitted in a PAC — [MS-PAC] requires all other \
                 bits zero)",
                name
            ));
        }
    }
    names
}

/// The name of a well-known RID within a domain: Node's `ridName()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rid_name(rid: u32) -> Option<&'static str> {
    Some(match rid {
        498 => "Enterprise Read-only Domain Controllers",
        500 => "Administrator",
        501 => "Guest",
        502 => "krbtgt",
        512 => "Domain Admins",
        513 => "Domain Users",
        514 => "Domain Guests",
        515 => "Domain Computers",
        516 => "Domain Controllers",
        517 => "Cert Publishers",
        518 => "Schema Admins",
        519 => "Enterprise Admins",
        520 => "Group Policy Creator Owners",
        521 => "Read-only Domain Controllers",
        525 => "Protected Users",
        526 => "Key Admins",
        527 => "Enterprise Key Admins",
        553 => "RAS and IAS Servers",
        571 => "Allowed RODC Password Replication Group",
        572 => "Denied RODC Password Replication Group",
        _ => return None,
    })
}

/// The name of a well-known SID: Node's `sidName()`. The two that matter
/// most when S4U is being looked at are S-1-18-1 and S-1-18-2, which record
/// HOW the identity was established.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sid_name(text: &str) -> Option<&'static str> {
    Some(match text {
        "S-1-1-0" => "Everyone",
        "S-1-5-2" => "NT AUTHORITY\\NETWORK",
        "S-1-5-9" => "Enterprise Domain Controllers",
        "S-1-5-11" => "NT AUTHORITY\\Authenticated Users",
        "S-1-5-14" => "NT AUTHORITY\\REMOTE INTERACTIVE LOGON",
        "S-1-5-15" => "NT AUTHORITY\\This Organization",
        "S-1-5-17" => "NT AUTHORITY\\IUSR",
        "S-1-5-18" => "NT AUTHORITY\\SYSTEM",
        "S-1-5-32-544" => "BUILTIN\\Administrators",
        "S-1-5-32-545" => "BUILTIN\\Users",
        "S-1-5-32-546" => "BUILTIN\\Guests",
        "S-1-5-32-548" => "BUILTIN\\Account Operators",
        "S-1-5-32-549" => "BUILTIN\\Server Operators",
        "S-1-5-32-550" => "BUILTIN\\Print Operators",
        "S-1-5-32-551" => "BUILTIN\\Backup Operators",
        "S-1-5-32-554" => "BUILTIN\\Pre-Windows 2000 Compatible Access",
        "S-1-5-64-10" => "NTLM Authentication",
        "S-1-5-64-14" => "SChannel Authentication",
        "S-1-5-64-21" => "Digest Authentication",
        "S-1-18-1" => "Authentication authority asserted identity",
        "S-1-18-2" => "Service asserted identity",
        "S-1-18-3" => "Fresh public key identity",
        "S-1-18-4" => "Key trust identity",
        "S-1-18-5" => "Key property MFA",
        "S-1-18-6" => "Key property attestation",
        "S-1-5-21-0-0-0-496" => "Compounded Authentication",
        "S-1-5-21-0-0-0-497" => "Claims Valid",
        _ => {
            // S-1-5-21-<three sub-authorities>-<RID>.
            let rest = text.strip_prefix("S-1-5-21-")?;
            let parts: Vec<&str> = rest.split('-').collect();
            let digits = |p: &&str| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            };
            if parts.len() != 4 || !parts.iter().all(digits) {
                return None;
            }
            return rid_name(parts[3].parse().ok()?);
        }
    })
}

/// A PAC found in a ticket, and the containers it was found through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundPac {
    #[serde(serialize_with = "hex::ser")]
    pub bytes: Vec<u8>,
    pub path: String,
}

/// Node's `findPacs()`: every PAC in an authorization-data list, through
/// the container types to four levels and sixty-four entries. All of them,
/// because a ticket with two is malformed in a way worth reporting.
#[tracing::instrument(level = "debug", skip_all)]
pub fn find_pacs(list: &[AuthorizationEntry]) -> Vec<FoundPac> {
    let mut found = Vec::new();
    let mut seen = 0;
    walk_containers(list, &[], 0, &mut seen, &mut found);
    found
}

fn walk_containers(
    entries: &[AuthorizationEntry],
    path: &[String],
    depth: usize,
    seen: &mut usize,
    found: &mut Vec<FoundPac>,
) {
    if depth > 4 {
        return;
    }
    for ad in entries {
        *seen += 1;
        if *seen > 64 {
            return;
        }
        let mut here = path.to_vec();
        here.push(ad_type_name(ad.r#type));
        if ad.r#type == ad_type::WIN2K_PAC {
            found.push(FoundPac {
                bytes: ad.data.clone(),
                path: here.join(" → "),
            });
        } else if ad.r#type == ad_type::IF_RELEVANT
            || ad.r#type == ad_type::MANDATORY_FOR_KDC
        {
            match asn1::read_tlv(&ad.data, 0, 0)
                .and_then(|t| read_authorization_data(&t))
            {
                Ok(inner) => {
                    walk_containers(&inner, &here, depth + 1, seen, found)
                }
                // A container that does not open is not a failure of the
                // ticket: other ad-types carry things nobody here reads.
                Err(e) => {
                    tracing::debug!("Caught in walk_containers(): {}", e)
                }
            }
        }
    }
}

/// PAC_SIGNATURE_DATA, [MS-PAC] section 2.8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Signature {
    pub signature_type: i32,
    pub signature_type_name: String,
    #[serde(serialize_with = "hex::ser")]
    pub signature: Vec<u8>,
    pub expected_length: Option<usize>,
    /// Present only when the issuing KDC is read-only.
    pub rodc_identifier: Option<u16>,
    #[serde(serialize_with = "hex::opt")]
    pub trailing: Option<Vec<u8>>,
    pub signature_offset_in_buffer: usize,
}

fn parse_signature(b: &[u8]) -> Krb5Result<Signature> {
    if b.len() < 4 {
        return refuse(format!(
            "krb5: a signature buffer of {} bytes",
            b.len()
        ));
    }
    // SIGNED: HMAC_MD5 is 0xFFFFFF76, which is -138.
    let signature_type = Reader::new(b)?.u32()? as i32;
    let rest = &b[4..];
    // An unknown type is a fact to report and not a parse failure: the
    // signature bytes are still worth showing.
    let expected = match profile_for_signature_type(signature_type) {
        Ok(profile) => Some(profile.checksum_bytes),
        Err(e) => {
            tracing::debug!("Caught in parse_signature(): {}", e);
            None
        }
    };
    let taken = expected.unwrap_or(rest.len()).min(rest.len());
    let (signature, trailing) = rest.split_at(taken);
    let rodc_identifier = match trailing {
        [low, high] => Some(u16::from_le_bytes([*low, *high])),
        _ => None,
    };
    Ok(Signature {
        signature_type,
        signature_type_name: signature_type_name(signature_type),
        signature: signature.to_vec(),
        expected_length: expected,
        rodc_identifier,
        trailing: match rodc_identifier {
            Some(_) => None,
            None => Some(trailing.to_vec()),
        },
        signature_offset_in_buffer: 4,
    })
}

/// PAC_CLIENT_INFO, [MS-PAC] section 2.7: a plain struct, not NDR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientInfo {
    pub client_id: FileTime,
    pub name: WideString,
}

fn parse_client_info(bytes: &[u8]) -> Krb5Result<ClientInfo> {
    let mut r = Reader::new(bytes)?;
    let client_id = ndr::read_file_time(&mut r)?;
    let length = r.u16()?;
    if length % 2 != 0 {
        return refuse(format!(
            "krb5: PAC_CLIENT_INFO NameLength is {} bytes, which is odd — \
             the name is UTF-16, so it must be even",
            length
        ));
    }
    if usize::from(length) > r.remaining() {
        return refuse(format!(
            "krb5: PAC_CLIENT_INFO says its name is {} bytes but only {} \
             remain in the buffer",
            length,
            r.remaining()
        ));
    }
    let mut name = Vec::with_capacity(usize::from(length / 2));
    for _ in 0..length / 2 {
        name.push(r.u16()?);
    }
    Ok(ClientInfo {
        client_id,
        name: WideString(name),
    })
}

/// UPN_DNS_INFO, [MS-PAC] section 2.10. Its offsets are from the start of
/// THIS BUFFER, not of the PAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpnDnsInfo {
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub upn: Option<WideString>,
    pub dns_domain_name: Option<WideString>,
    pub sam_name: Option<WideString>,
    pub sid: Option<Sid>,
    pub extended: bool,
}

fn utf16_at(
    b: &[u8],
    offset: u16,
    length: u16,
    what: &str,
) -> Krb5Result<Option<WideString>> {
    if length == 0 {
        return Ok(None);
    }
    if length % 2 != 0 {
        return refuse(format!(
            "krb5: UPN_DNS_INFO's {} length is {}, which is odd",
            what, length
        ));
    }
    let from = usize::from(offset);
    let Some(run) = b.get(from..from + usize::from(length)) else {
        return refuse(format!(
            "krb5: UPN_DNS_INFO's {} claims {} bytes at offset {}, past the \
             end of its {}-byte buffer",
            what,
            length,
            offset,
            b.len()
        ));
    };
    Ok(Some(WideString(
        run.chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect(),
    )))
}

fn parse_upn_dns_info(b: &[u8]) -> Krb5Result<UpnDnsInfo> {
    let mut r = Reader::new(b)?;
    let (upn_length, upn_offset) = (r.u16()?, r.u16()?);
    let (dns_length, dns_offset) = (r.u16()?, r.u16()?);
    let flags = r.u32()?;
    let mut flag_names = Vec::new();
    if flags & UPN_DNS_FLAG_NO_UPN_ATTRIBUTE != 0 {
        flag_names.push(
            "U (no userPrincipalName attribute; this UPN was constructed)"
                .to_string(),
        );
    }
    let extended = flags & UPN_DNS_FLAG_EXTENDED != 0;
    if extended {
        flag_names.push("S (extended with the SAM name and SID)".to_string());
    }
    let mut info = UpnDnsInfo {
        flags,
        flag_names,
        upn: utf16_at(b, upn_offset, upn_length, "UPN")?,
        dns_domain_name: utf16_at(
            b,
            dns_offset,
            dns_length,
            "DNS domain name",
        )?,
        sam_name: None,
        sid: None,
        extended,
    };
    // The four extra fields exist only when S is set: read otherwise, they
    // are the UPN's own characters.
    if extended {
        r.seek(12)?;
        let (sam_length, sam_offset) = (r.u16()?, r.u16()?);
        let (sid_length, sid_offset) = (r.u16()?, r.u16()?);
        info.sam_name = utf16_at(b, sam_offset, sam_length, "SAM name")?;
        if sid_length != 0 {
            let from = usize::from(sid_offset);
            let Some(run) = b.get(from..from + usize::from(sid_length)) else {
                return refuse(format!(
                    "krb5: UPN_DNS_INFO's SID claims {} bytes at offset {}, \
                     past the end of its {}-byte buffer",
                    sid_length,
                    sid_offset,
                    b.len()
                ));
            };
            info.sid = Some(ndr::read_sid(&mut Reader::new(run)?)?);
        }
    }
    Ok(info)
}

/// PAC_ATTRIBUTES_INFO, [MS-PAC] section 2.14.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttributesInfo {
    /// In BITS, not bytes.
    pub flags_length: u32,
    pub flags: u32,
    pub words: Vec<u32>,
    pub flag_names: Vec<String>,
    pub unknown_bits: u32,
}

fn parse_attributes_info(bytes: &[u8]) -> Krb5Result<AttributesInfo> {
    let mut r = Reader::new(bytes)?;
    let flags_length = r.u32()?;
    let mut words = Vec::new();
    while r.remaining() >= 4 {
        words.push(r.u32()?);
    }
    let flags = words.first().copied().unwrap_or(0);
    Ok(AttributesInfo {
        flags_length,
        flags,
        words,
        flag_names: flag_names(PAC_ATTRIBUTE_FLAGS, flags),
        unknown_bits: unknown_flag_bits(PAC_ATTRIBUTE_FLAGS, flags),
    })
}

/// PAC_REQUESTOR_SID, [MS-PAC] section 2.15: a SID with no NDR
/// conformance ahead of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestorSid {
    pub sid: Sid,
    pub name: Option<&'static str>,
}

fn parse_requestor_sid(bytes: &[u8]) -> Krb5Result<RequestorSid> {
    let sid = ndr::read_sid(&mut Reader::new(bytes)?)?;
    let name = sid_name(&sid.text);
    Ok(RequestorSid { sid, name })
}

/// PAC_REQUESTOR_GUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestorGuid {
    pub guid: String,
}

fn parse_requestor_guid(b: &[u8]) -> Krb5Result<RequestorGuid> {
    if b.len() < 16 {
        return refuse(format!(
            "krb5: a GUID buffer of {} bytes; 16 are needed",
            b.len()
        ));
    }
    let hex = sts_kerberos::primitives::to_hex;
    // The first three fields are little-endian and the last two are not.
    Ok(RequestorGuid {
        guid: format!(
            "{}-{}-{}-{}-{}",
            hex(&[b[3], b[2], b[1], b[0]]),
            hex(&[b[5], b[4]]),
            hex(&[b[7], b[6]]),
            hex(&b[8..10]),
            hex(&b[10..16])
        ),
    })
}

/// S4U_DELEGATION_INFO, [MS-PAC] section 2.9: the audit trail of a
/// constrained-delegation chain, appended to on each S4U2proxy hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationInfo {
    pub ndr: MarshallingHeaders,
    #[serde(rename = "s4u2proxyTarget")]
    pub s4u2proxy_target: Option<WideString>,
    pub transited_services: Vec<Option<WideString>>,
    pub bytes_unread: usize,
}

fn parse_delegation_info(bytes: &[u8]) -> Krb5Result<DelegationInfo> {
    let mut r = Reader::new(bytes)?;
    let headers = ndr::read_type_marshalling_headers(&mut r)?;
    if !r.pointer()? {
        return refuse(
            "krb5: the delegation information's top-level pointer is NULL",
        );
    }
    let target = ndr::read_unicode_string_header(&mut r)?;
    let list_size = r.u32()?;
    let list_present = r.pointer()?;
    let target = ndr::read_unicode_string_value(&mut r, target.present)?;
    let mut services = Vec::new();
    if list_present {
        let declared = r.array_count("transited service(s)")?;
        if declared != list_size {
            return refuse(format!(
                "krb5: TransitedListSize is {} but the array's own \
                 conformant count is {}",
                list_size, declared
            ));
        }
        // Every element's header first, then every element's characters.
        let mut heads = Vec::new();
        for _ in 0..declared {
            heads.push(ndr::read_unicode_string_header(&mut r)?);
        }
        for head in heads {
            services
                .push(ndr::read_unicode_string_value(&mut r, head.present)?);
        }
    } else if list_size != 0 {
        return refuse(format!(
            "krb5: TransitedListSize is {} but the array pointer is NULL",
            list_size
        ));
    }
    Ok(DelegationInfo {
        ndr: headers,
        s4u2proxy_target: target,
        transited_services: services,
        bytes_unread: r.remaining(),
    })
}

/// A group within a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub relative_id: u32,
    pub attributes: u32,
    pub attribute_names: Vec<String>,
    pub name: Option<&'static str>,
}

/// A SID outside the logon domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraSid {
    pub sid: Option<Sid>,
    pub text: Option<String>,
    pub name: Option<&'static str>,
    pub attributes: u32,
    pub attribute_names: Vec<String>,
}

/// KERB_VALIDATION_INFO, [MS-PAC] section 2.5: every group membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogonInfo {
    pub ndr: MarshallingHeaders,
    pub logon_time: FileTime,
    pub logoff_time: FileTime,
    pub kick_off_time: FileTime,
    pub password_last_set: FileTime,
    pub password_can_change: FileTime,
    pub password_must_change: FileTime,
    pub logon_count: u16,
    pub bad_password_count: u16,
    pub user_id: u32,
    pub primary_group_id: u32,
    pub user_flags: u32,
    #[serde(serialize_with = "hex::ser")]
    pub user_session_key: Vec<u8>,
    pub reserved1: [u32; 2],
    pub user_account_control: u32,
    pub sub_auth_status: u32,
    #[serde(rename = "lastSuccessfulILogon")]
    pub last_successful_ilogon: FileTime,
    #[serde(rename = "lastFailedILogon")]
    pub last_failed_ilogon: FileTime,
    #[serde(rename = "failedILogonCount")]
    pub failed_ilogon_count: u32,
    pub reserved3: u32,
    pub groups: Vec<Group>,
    pub logon_domain_id: Option<Sid>,
    pub extra_sids: Vec<ExtraSid>,
    pub resource_group_domain_sid: Option<Sid>,
    pub resource_groups: Vec<Group>,
    pub effective_name: Option<WideString>,
    pub full_name: Option<WideString>,
    pub logon_script: Option<WideString>,
    pub profile_path: Option<WideString>,
    pub home_directory: Option<WideString>,
    pub home_directory_drive: Option<WideString>,
    pub logon_server: Option<WideString>,
    pub logon_domain_name: Option<WideString>,
    pub user_flag_names: Vec<String>,
    pub user_account_control_names: Vec<String>,
    pub user_sid: Option<String>,
    pub primary_group_sid: Option<String>,
    pub bytes_unread: usize,
    pub notes: Vec<String>,
}

fn read_groups(r: &mut Reader<'_>, count: u32) -> Krb5Result<Vec<Group>> {
    let mut out = Vec::new();
    for _ in 0..count {
        let relative_id = r.u32()?;
        let attributes = r.u32()?;
        out.push(Group {
            relative_id,
            attributes,
            attribute_names: group_attribute_names(attributes),
            name: rid_name(relative_id),
        });
    }
    Ok(out)
}

fn read_extra_sids(
    r: &mut Reader<'_>,
    count: u32,
) -> Krb5Result<Vec<ExtraSid>> {
    // Every element's fixed part, and only then every SID.
    let mut pending = Vec::new();
    for _ in 0..count {
        pending.push((r.pointer()?, r.u32()?));
    }
    let mut out = Vec::with_capacity(pending.len());
    for (present, attributes) in pending {
        let sid = if present {
            Some(ndr::read_conformant_sid(r)?)
        } else {
            None
        };
        let text = sid.as_ref().map(|s| s.text.clone());
        out.push(ExtraSid {
            name: text.as_deref().and_then(sid_name),
            text,
            sid,
            attributes,
            attribute_names: group_attribute_names(attributes),
        });
    }
    Ok(out)
}

/// Node's `parseLogonInfo()`: the fields in the IDL's order, then the
/// referents in the order their pointers appeared.
fn parse_logon_info(bytes: &[u8]) -> Krb5Result<LogonInfo> {
    let mut r = Reader::new(bytes)?;
    let r = &mut r;
    let headers = ndr::read_type_marshalling_headers(r)?;
    if !r.pointer()? {
        return refuse(
            "krb5: the logon information's top-level pointer is NULL — \
             there is a KERB_VALIDATION_INFO buffer with no \
             KERB_VALIDATION_INFO in it",
        );
    }
    let logon_time = ndr::read_file_time(r)?;
    let logoff_time = ndr::read_file_time(r)?;
    let kick_off_time = ndr::read_file_time(r)?;
    let password_last_set = ndr::read_file_time(r)?;
    let password_can_change = ndr::read_file_time(r)?;
    let password_must_change = ndr::read_file_time(r)?;
    let mut text_present = [false; 6];
    for present in &mut text_present {
        *present = ndr::read_unicode_string_header(r)?.present;
    }
    let logon_count = r.u16()?;
    let bad_password_count = r.u16()?;
    let user_id = r.u32()?;
    let primary_group_id = r.u32()?;
    let group_count = r.u32()?;
    let groups_present = r.pointer()?;
    let user_flags = r.u32()?;
    let user_session_key = r.bytes(16)?.to_vec();
    let server_present = ndr::read_unicode_string_header(r)?.present;
    let domain_present = ndr::read_unicode_string_header(r)?.present;
    let domain_id_present = r.pointer()?;
    let reserved1 = [r.u32()?, r.u32()?];
    let user_account_control = r.u32()?;
    let sub_auth_status = r.u32()?;
    let last_successful_ilogon = ndr::read_file_time(r)?;
    let last_failed_ilogon = ndr::read_file_time(r)?;
    let failed_ilogon_count = r.u32()?;
    let reserved3 = r.u32()?;
    let sid_count = r.u32()?;
    let extra_sids_present = r.pointer()?;
    let resource_sid_present = r.pointer()?;
    let resource_count = r.u32()?;
    let resource_present = r.pointer()?;

    let effective_name = ndr::read_unicode_string_value(r, text_present[0])?;
    let full_name = ndr::read_unicode_string_value(r, text_present[1])?;
    let logon_script = ndr::read_unicode_string_value(r, text_present[2])?;
    let profile_path = ndr::read_unicode_string_value(r, text_present[3])?;
    let home_directory = ndr::read_unicode_string_value(r, text_present[4])?;
    let home_directory_drive =
        ndr::read_unicode_string_value(r, text_present[5])?;
    let mut groups = Vec::new();
    if groups_present {
        let declared = r.array_count("group membership(s)")?;
        if declared != group_count {
            return refuse(format!(
                "krb5: GroupCount is {} but the array's own conformant \
                 count is {}",
                group_count, declared
            ));
        }
        groups = read_groups(r, declared)?;
    } else if group_count != 0 {
        return refuse(format!(
            "krb5: GroupCount is {} but the GroupIds pointer is NULL",
            group_count
        ));
    }
    let logon_server = ndr::read_unicode_string_value(r, server_present)?;
    let logon_domain_name = ndr::read_unicode_string_value(r, domain_present)?;
    let logon_domain_id = if domain_id_present {
        Some(ndr::read_conformant_sid(r)?)
    } else {
        None
    };
    let mut extra_sids = Vec::new();
    if extra_sids_present {
        let declared = r.array_count("extra SID(s)")?;
        if declared != sid_count {
            return refuse(format!(
                "krb5: SidCount is {} but the ExtraSids array's own \
                 conformant count is {}",
                sid_count, declared
            ));
        }
        extra_sids = read_extra_sids(r, declared)?;
    } else if sid_count != 0 {
        return refuse(format!(
            "krb5: SidCount is {} but the ExtraSids pointer is NULL",
            sid_count
        ));
    }
    let resource_group_domain_sid = if resource_sid_present {
        Some(ndr::read_conformant_sid(r)?)
    } else {
        None
    };
    let mut resource_groups = Vec::new();
    if resource_present {
        let declared = r.array_count("resource group(s)")?;
        if declared != resource_count {
            return refuse(format!(
                "krb5: ResourceGroupCount is {} but the array's own \
                 conformant count is {}",
                resource_count, declared
            ));
        }
        resource_groups = read_groups(r, declared)?;
    }
    let domain = logon_domain_id.as_ref();
    let mut info = LogonInfo {
        ndr: headers,
        logon_time,
        logoff_time,
        kick_off_time,
        password_last_set,
        password_can_change,
        password_must_change,
        logon_count,
        bad_password_count,
        user_id,
        primary_group_id,
        user_flags,
        user_session_key,
        reserved1,
        user_account_control,
        sub_auth_status,
        last_successful_ilogon,
        last_failed_ilogon,
        failed_ilogon_count,
        reserved3,
        user_sid: domain.map(|d| d.with_rid(user_id)),
        primary_group_sid: domain.map(|d| d.with_rid(primary_group_id)),
        groups,
        logon_domain_id,
        extra_sids,
        resource_group_domain_sid,
        resource_groups,
        effective_name,
        full_name,
        logon_script,
        profile_path,
        home_directory,
        home_directory_drive,
        logon_server,
        logon_domain_name,
        user_flag_names: flag_names(USER_FLAGS, user_flags),
        user_account_control_names: flag_names(
            USER_ACCOUNT_CONTROL,
            user_account_control,
        ),
        bytes_unread: r.remaining(),
        notes: Vec::new(),
    };
    info.notes = consistency_notes(&info, sid_count, resource_count);
    Ok(info)
}

/// The cross-checks [MS-PAC] states as MUSTs. Each is a real
/// misconfiguration or a forgery's tell, and none stops the structure
/// parsing, which is why they are checked deliberately.
fn consistency_notes(
    info: &LogonInfo,
    sid_count: u32,
    resource_count: u32,
) -> Vec<String> {
    let mut notes = Vec::new();
    let extra = info.user_flags & USER_FLAG_EXTRA_SIDS != 0;
    if sid_count != 0 && !extra {
        notes.push(format!(
            "SidCount is {} but the EXTRA_SIDS flag (D) is not set. \
             [MS-PAC] section 2.5 requires it, and a service that trusts \
             the flag will ignore these SIDs.",
            sid_count
        ));
    }
    if extra && sid_count == 0 {
        notes.push(
            "The EXTRA_SIDS flag (D) is set but SidCount is 0.".to_string(),
        );
    }
    if resource_count != 0 && info.user_flags & USER_FLAG_RESOURCE_GROUPS == 0 {
        notes.push(format!(
            "ResourceGroupCount is {} but the RESOURCE_GROUPS flag (H) is \
             not set, which [MS-PAC] section 2.5 requires.",
            resource_count
        ));
    }
    if info.user_id == 0 {
        notes.push(
            "UserId is 0, which means the account's own SID is the FIRST \
             SID in ExtraSids rather than LogonDomainId + UserId."
                .to_string(),
        );
    }
    let ntlm: Vec<&str> = info
        .user_flag_names
        .iter()
        .filter(|n| n.contains("NTLM only"))
        .map(String::as_str)
        .collect();
    if !ntlm.is_empty() {
        notes.push(format!(
            "UserFlags carries {}. [MS-PAC] section 2.5 says these are set \
             only by NTLM and MUST be zero for Kerberos.",
            ntlm.join(", ")
        ));
    }
    if info.reserved1 != [0, 0] {
        notes.push(format!(
            "Reserved1 is not zero ({}, {}); [MS-PAC] requires zero.",
            info.reserved1[0], info.reserved1[1]
        ));
    }
    let unknown =
        unknown_flag_bits(USER_ACCOUNT_CONTROL, info.user_account_control);
    if unknown != 0 {
        notes.push(format!(
            "UserAccountControl has undefined bits set (0x{:x}).",
            unknown
        ));
    }
    // NDR pads to a multiple of eight, so up to seven are expected. More
    // means a field was misread and every value above still looks sane.
    if info.bytes_unread > 7 {
        notes.push(format!(
            "{} bytes of this buffer were not consumed. NDR pads to a \
             multiple of 8, so at most 7 are expected; this many means a \
             field was read at the wrong offset and the values above may be \
             wrong even though they look plausible.",
            info.bytes_unread
        ));
    }
    notes
}

/// What a buffer was read as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Parsed {
    LogonInfo(Box<LogonInfo>),
    ClientInfo(ClientInfo),
    UpnDnsInfo(UpnDnsInfo),
    AttributesInfo(AttributesInfo),
    RequestorSid(RequestorSid),
    RequestorGuid(RequestorGuid),
    DelegationInfo(DelegationInfo),
    ClaimsInfo(Box<ClaimsInfo>),
    Signature(Signature),
}

/// `None` for a type that is listed and not decoded: "present, not
/// decoded" is a different fact from "absent".
fn parse_buffer(t: u32, b: &[u8]) -> Krb5Result<Option<Parsed>> {
    Ok(Some(match t {
        bt::LOGON_INFO => Parsed::LogonInfo(Box::new(parse_logon_info(b)?)),
        bt::CLIENT_INFO => Parsed::ClientInfo(parse_client_info(b)?),
        bt::UPN_DNS_INFO => Parsed::UpnDnsInfo(parse_upn_dns_info(b)?),
        bt::ATTRIBUTES_INFO => {
            Parsed::AttributesInfo(parse_attributes_info(b)?)
        }
        bt::REQUESTOR_SID => Parsed::RequestorSid(parse_requestor_sid(b)?),
        bt::REQUESTOR_GUID => Parsed::RequestorGuid(parse_requestor_guid(b)?),
        bt::DELEGATION_INFO => {
            Parsed::DelegationInfo(parse_delegation_info(b)?)
        }
        bt::CLIENT_CLAIMS | bt::DEVICE_CLAIMS => {
            Parsed::ClaimsInfo(Box::new(parse_claims_info(b)?))
        }
        t if is_signature_buffer(t) => Parsed::Signature(parse_signature(b)?),
        _ => return Ok(None),
    }))
}

/// One PAC_INFO_BUFFER, what it holds, and what was wrong with it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Buffer {
    pub r#type: u32,
    pub type_name: String,
    pub size: u32,
    /// A double, as Node holds it; past 2^53 it is out of the PAC anyway.
    pub offset: f64,
    #[serde(serialize_with = "hex::opt")]
    pub bytes: Option<Vec<u8>>,
    pub parsed: Option<Parsed>,
    pub error: Option<String>,
}

impl Buffer {
    fn signature(&self) -> Option<&Signature> {
        match &self.parsed {
            Some(Parsed::Signature(s)) => Some(s),
            _ => None,
        }
    }
}

/// A PACTYPE as read. One unreadable buffer does not cost the reader the
/// others: it is recorded against the buffer and among the problems.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Pac {
    pub c_buffers: u32,
    pub version: u32,
    pub buffers: Vec<Buffer>,
    pub problems: Vec<String>,
    #[serde(serialize_with = "hex::ser")]
    pub raw: Vec<u8>,
}

impl Pac {
    /// Node's `parsePac()`: [MS-PAC] section 2.3. NOT NDR: a plain
    /// little-endian struct whose buffer offsets are multiples of eight.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(all: &[u8]) -> Krb5Result<Pac> {
        let mut r = Reader::new(all)?;
        let mut problems = Vec::new();
        let c_buffers = r.u32()?;
        let version = r.u32()?;
        if version != 0 {
            problems.push(format!(
                "The PACTYPE Version is {}; [MS-PAC] section 2.3 requires 0.",
                version
            ));
        }
        if c_buffers == 0 {
            return refuse("krb5: this PAC declares zero buffers");
        }
        if c_buffers > MAX_BUFFERS {
            return refuse(format!(
                "krb5: this PAC declares {} buffers (a real one has a \
                 handful) — these bytes are probably not a PAC, or not \
                 being read little-endian",
                c_buffers
            ));
        }
        let table = 8 + c_buffers as usize * 16;
        if table > all.len() {
            return refuse(format!(
                "krb5: this PAC declares {} buffers, whose table alone \
                 would need {} bytes of a {}-byte structure",
                c_buffers,
                table,
                all.len()
            ));
        }
        let mut buffers = Vec::with_capacity(c_buffers as usize);
        for i in 0..c_buffers {
            let t = r.u32()?;
            let size = r.u32()?;
            let offset = r.u64()?;
            let mut entry = Buffer {
                r#type: t,
                type_name: buffer_type_name(t),
                size,
                offset: offset.number(),
                bytes: None,
                parsed: None,
                error: None,
            };
            let from = offset.low as usize;
            let run = if offset.high == 0 {
                all.get(from..from + size as usize)
            } else {
                None
            };
            match run {
                None => {
                    let error = format!(
                        "This buffer claims {} bytes at offset {}, which is \
                         outside the {}-byte PAC.",
                        size,
                        entry.offset,
                        all.len()
                    );
                    problems.push(format!(
                        "Buffer {} ({}): {}",
                        i, entry.type_name, error
                    ));
                    entry.error = Some(error);
                }
                Some(run) => {
                    if from % 8 != 0 {
                        problems.push(format!(
                            "Buffer {} ({}) starts at offset {}, which is \
                             not a multiple of 8 — [MS-PAC] section 2.4 \
                             requires it. Windows will reject this PAC.",
                            i, entry.type_name, from
                        ));
                    }
                    entry.bytes = Some(run.to_vec());
                }
            }
            buffers.push(entry);
        }
        for entry in &mut buffers {
            let Some(bytes) = &entry.bytes else {
                continue;
            };
            match parse_buffer(entry.r#type, bytes) {
                Ok(parsed) => entry.parsed = parsed,
                Err(e) => {
                    problems.push(format!(
                        "{} did not parse: {}",
                        entry.type_name, e
                    ));
                    entry.error = Some(e.0);
                }
            }
        }
        let mut pac = Pac {
            c_buffers,
            version,
            buffers,
            problems,
            raw: all.to_vec(),
        };
        pac.check_required_buffers();
        Ok(pac)
    }

    /// The first buffer of a type: Node's `bufferOfType()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn buffer(&self, t: u32) -> Option<&Buffer> {
        self.buffers.iter().find(|b| b.r#type == t)
    }

    /// The logon information, when it is there and was read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn logon_info(&self) -> Option<&LogonInfo> {
        match &self.buffer(bt::LOGON_INFO)?.parsed {
            Some(Parsed::LogonInfo(info)) => Some(info),
            _ => None,
        }
    }

    fn count(&self, t: u32) -> usize {
        self.buffers.iter().filter(|b| b.r#type == t).count()
    }

    /// [MS-PAC] section 2.4's required buffers. A duplicate is worth naming
    /// because the rule is "ignore the second", so a forged second one is
    /// invisible unless somebody counts.
    fn check_required_buffers(&mut self) {
        for (t, name) in [
            (bt::LOGON_INFO, "Logon information"),
            (bt::CLIENT_INFO, "Client name and ticket information"),
        ] {
            let n = self.count(t);
            if n == 0 {
                self.problems.push(format!(
                    "There is no {} buffer. [MS-PAC] section 2.4 requires \
                     one.",
                    name
                ));
            } else if n > 1 {
                self.problems.push(format!(
                    "There are {} {} buffers. Only the first is used; the \
                     rest MUST be ignored, so a second one is a place to \
                     hide something.",
                    n, name
                ));
            }
        }
        for t in [bt::SERVER_CHECKSUM, bt::KDC_CHECKSUM] {
            if self.count(t) == 0 {
                self.problems.push(format!(
                    "There is no {} buffer. A PAC in a ticket always \
                     carries one; without it nothing about this PAC can be \
                     verified.",
                    buffer_type_name(t)
                ));
            }
        }
    }

    /// The PAC as it stood when a signature was computed: Node's
    /// `pacWithSignaturesZeroed()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_signatures_zeroed(&self, types: &[u32]) -> Vec<u8> {
        let mut copy = self.raw.clone();
        for b in self.buffers.iter().filter(|b| types.contains(&b.r#type)) {
            if let Some(s) = b.signature() {
                let from = b.offset as usize + s.signature_offset_in_buffer;
                copy[from..from + s.signature.len()].fill(0);
            }
        }
        copy
    }
}

/// Whose key a signature is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Service,
    Krbtgt,
}

impl Role {
    // A hot path: a constant's name, asked per signature; no span.
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Service => "service key",
            Role::Krbtgt => "krbtgt key",
        }
    }
}

/// What one signature covers.
struct Coverage {
    r#type: u32,
    role: Role,
    data: Option<Vec<u8>>,
    missing: &'static str,
    note: &'static str,
}

/// The ONE statement of what each signature covers: Node's
/// `signatureCoverage()`.
fn signature_coverage(pac: &Pac, ticket: Option<&[u8]>) -> [Coverage; 4] {
    let server = pac
        .buffer(bt::SERVER_CHECKSUM)
        .and_then(Buffer::signature)
        .map(|s| s.signature.clone());
    [
        Coverage {
            r#type: bt::SERVER_CHECKSUM,
            role: Role::Service,
            data: Some(pac.with_signatures_zeroed(&[
                bt::SERVER_CHECKSUM,
                bt::KDC_CHECKSUM,
            ])),
            missing: "",
            note: "This is the one a SERVICE can check for itself — it is \
                   signed with the service's own long-term key.",
        },
        Coverage {
            r#type: bt::KDC_CHECKSUM,
            role: Role::Krbtgt,
            data: server,
            missing: "there is no server signature for it to counter-sign",
            note: "A counter-signature over the server signature ALONE, not \
                   over the PAC. Only a KDC holds the key, which is what \
                   makes it the one a forged PAC cannot produce.",
        },
        Coverage {
            r#type: bt::EXTENDED_KDC_CHECKSUM,
            role: Role::Krbtgt,
            data: Some(pac.with_signatures_zeroed(&[
                bt::SERVER_CHECKSUM,
                bt::KDC_CHECKSUM,
                bt::EXTENDED_KDC_CHECKSUM,
            ])),
            missing: "",
            note: "Added by the CVE-2022-37967 hardening: the KDC signature \
                   covers only the server signature, so this one covers the \
                   whole PAC.",
        },
        Coverage {
            r#type: bt::TICKET_CHECKSUM,
            role: Role::Krbtgt,
            data: ticket.map(<[u8]>::to_vec),
            missing: "the EncTicketPart it covers was not supplied. It is \
                      the DER of the ticket with this PAC's ad-data \
                      replaced by a single zero byte, so it binds the PAC \
                      to ONE ticket",
            note: "Binds this PAC to one specific ticket, so a PAC cannot \
                   be lifted out of one and dropped into another.",
        },
    ]
}

/// The verdict on one signature. `verified` is `None` when nothing could
/// be said, which is not the same as `false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureVerdict {
    pub r#type: u32,
    pub name: String,
    pub signature_type: Option<i32>,
    pub signature_type_name: Option<String>,
    pub verified: Option<bool>,
    pub note: String,
}

/// The keys a caller vouches for by role, and the ticket the ticket
/// signature covers.
#[derive(Debug, Clone, Default)]
pub struct VerifyKeys<'a> {
    pub server_key: Option<&'a EncryptionKey>,
    pub kdc_key: Option<&'a EncryptionKey>,
    /// The EncTicketPart's DER with this PAC's ad-data as one zero byte.
    pub ticket_bytes: Option<&'a [u8]>,
}

impl VerifyKeys<'_> {
    fn for_role(&self, role: Role) -> Option<&EncryptionKey> {
        match role {
            Role::Service => self.server_key,
            Role::Krbtgt => self.kdc_key,
        }
    }
}

fn did_not_parse(entry: &Buffer) -> String {
    match &entry.error {
        Some(e) => format!("This signature buffer did not parse: {}", e),
        None => "This signature buffer did not parse.".to_string(),
    }
}

/// Node's `verifySignatures()`: each signature separately and by name,
/// because they answer different questions and a caller rarely has every
/// key. (`verifySignaturesWithAnyKey()`, the parent project's decoder
/// page's, has no caller in this service and is not ported.)
///
/// CPU work: up to four keyed checksums.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_signatures(
    pac: &Pac,
    keys: &VerifyKeys<'_>,
) -> Vec<SignatureVerdict> {
    let mut results = Vec::new();
    for c in signature_coverage(pac, keys.ticket_bytes) {
        let Some(entry) = pac.buffer(c.r#type) else {
            continue;
        };
        let label = c.role.as_str();
        let signature = entry.signature();
        let note = if c.data.is_none() { c.missing } else { c.note };
        let (verified, note) = match (signature, keys.for_role(c.role)) {
            (None, _) => (None, did_not_parse(entry)),
            (Some(_), None) => (
                None,
                format!("Not checked: no {} was supplied. {}", label, note),
            ),
            (Some(s), Some(key)) => match &c.data {
                None => (None, format!("Not checked: {}", note)),
                Some(data) => check_signature(s, key, label, data),
            },
        };
        results.push(SignatureVerdict {
            r#type: c.r#type,
            name: buffer_type_name(c.r#type),
            signature_type: signature.map(|s| s.signature_type),
            signature_type_name: signature
                .map(|s| s.signature_type_name.clone()),
            verified,
            note,
        });
    }
    results
}

fn check_signature(
    s: &Signature,
    key: &EncryptionKey,
    label: &str,
    data: &[u8],
) -> (Option<bool>, String) {
    let checked = profile_for_signature_type(s.signature_type).and_then(|p| {
        if p.id != key.etype {
            return Ok((
                false,
                // What a KDC and a service disagreeing about etypes looks
                // like from outside.
                format!(
                    "This signature is {}, which belongs to etype {}, but \
                     the {} supplied is etype {}. The key cannot verify \
                     this signature whatever its value.",
                    s.signature_type_name, p.id, label, key.etype
                ),
            ));
        }
        let ok = p.verify_checksum(
            &key.key,
            KERB_NON_KERB_CKSUM_SALT,
            data,
            &s.signature,
        )?;
        Ok((
            ok,
            if ok {
                format!("Verified with the {}.", label)
            } else {
                format!(
                    "DOES NOT verify with the {} supplied. Either the key \
                     is wrong or the PAC has been altered since it was \
                     signed.",
                    label
                )
            },
        ))
    });
    match checked {
        Ok((ok, note)) => (Some(ok), note),
        // On the result rather than returned: one signature that cannot be
        // checked must not hide the verdict on the others.
        Err(e) => (Some(false), format!("Could not be checked: {}", e)),
    }
}

/// A group to write; the default attributes are mandatory, enabled by
/// default and enabled (and, for a resource group, RESOURCE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupSpec {
    pub relative_id: u32,
    pub attributes: Option<u32>,
}

/// An extra SID to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraSidSpec {
    pub sid: String,
    pub attributes: Option<u32>,
}

/// KERB_VALIDATION_INFO to write. The default is what Node writes for a
/// field its caller did not name: the three expiries "never", every other
/// time unset, a NORMAL_ACCOUNT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogonInfoSpec {
    pub logon_time: FileTimeSpec,
    pub logoff_time: FileTimeSpec,
    pub kick_off_time: FileTimeSpec,
    pub password_last_set: FileTimeSpec,
    pub password_can_change: FileTimeSpec,
    pub password_must_change: FileTimeSpec,
    pub effective_name: Option<WideString>,
    pub full_name: Option<WideString>,
    pub logon_script: Option<WideString>,
    pub profile_path: Option<WideString>,
    pub home_directory: Option<WideString>,
    pub home_directory_drive: Option<WideString>,
    pub logon_count: u16,
    pub bad_password_count: u16,
    pub user_id: u32,
    pub primary_group_id: u32,
    pub groups: Vec<GroupSpec>,
    /// `None` derives D and H from what is written, which [MS-PAC] makes a
    /// MUST: a PAC whose flags drift has extra SIDs a service ignores.
    pub user_flags: Option<u32>,
    /// Zero for Kerberos.
    pub user_session_key: [u8; 16],
    pub logon_server: Option<WideString>,
    pub logon_domain_name: Option<WideString>,
    pub logon_domain_id: Option<String>,
    pub user_account_control: u32,
    pub sub_auth_status: u32,
    pub last_successful_ilogon: FileTimeSpec,
    pub last_failed_ilogon: FileTimeSpec,
    pub failed_ilogon_count: u32,
    pub extra_sids: Vec<ExtraSidSpec>,
    pub resource_group_domain_sid: Option<String>,
    pub resource_groups: Vec<GroupSpec>,
}

impl Default for LogonInfoSpec {
    fn default() -> Self {
        LogonInfoSpec {
            logon_time: FileTimeSpec::Unset,
            logoff_time: FileTimeSpec::Never,
            kick_off_time: FileTimeSpec::Never,
            password_last_set: FileTimeSpec::Unset,
            password_can_change: FileTimeSpec::Unset,
            password_must_change: FileTimeSpec::Never,
            effective_name: None,
            full_name: None,
            logon_script: None,
            profile_path: None,
            home_directory: None,
            home_directory_drive: None,
            logon_count: 0,
            bad_password_count: 0,
            user_id: 0,
            primary_group_id: 0,
            groups: Vec::new(),
            user_flags: None,
            user_session_key: [0; 16],
            logon_server: None,
            logon_domain_name: None,
            logon_domain_id: None,
            user_account_control: 0x10,
            sub_auth_status: 0,
            last_successful_ilogon: FileTimeSpec::Unset,
            last_failed_ilogon: FileTimeSpec::Unset,
            failed_ilogon_count: 0,
            extra_sids: Vec::new(),
            resource_group_domain_sid: None,
            resource_groups: Vec::new(),
        }
    }
}

const DEFAULT_GROUP_ATTRIBUTES: u32 = 0x0000_0007;
const DEFAULT_RESOURCE_ATTRIBUTES: u32 = 0x2000_0007;

/// An empty SID is no SID: Node tests these for truth.
fn sid_of(text: &Option<String>) -> Krb5Result<Option<Sid>> {
    match text.as_deref() {
        None | Some("") => Ok(None),
        Some(text) => Sid::parse(text).map(Some),
    }
}

fn write_groups(w: &mut Writer, groups: &[GroupSpec], default: u32) {
    if groups.is_empty() {
        return;
    }
    w.u32(groups.len() as u32);
    for g in groups {
        w.u32(g.relative_id);
        w.u32(g.attributes.unwrap_or(default));
    }
}

/// Node's `encodeLogonInfo()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_logon_info(spec: &LogonInfoSpec) -> Krb5Result<Vec<u8>> {
    let domain = sid_of(&spec.logon_domain_id)?;
    let extra = spec
        .extra_sids
        .iter()
        .map(|e| Sid::parse(&e.sid))
        .collect::<Krb5Result<Vec<Sid>>>()?;
    let resource_domain = sid_of(&spec.resource_group_domain_sid)?;
    let texts = [
        &spec.effective_name,
        &spec.full_name,
        &spec.logon_script,
        &spec.profile_path,
        &spec.home_directory,
        &spec.home_directory_drive,
    ];
    let mut w = Writer::new();
    w.type_marshalling_headers();
    w.pointer(true);
    for at in [
        spec.logon_time,
        spec.logoff_time,
        spec.kick_off_time,
        spec.password_last_set,
        spec.password_can_change,
        spec.password_must_change,
    ] {
        w.file_time(at);
    }
    for text in texts {
        w.unicode_string_header(text.as_ref());
    }
    w.u16(spec.logon_count);
    w.u16(spec.bad_password_count);
    w.u32(spec.user_id);
    w.u32(spec.primary_group_id);
    w.u32(spec.groups.len() as u32);
    w.pointer(!spec.groups.is_empty());
    let mut derived = 0;
    if !extra.is_empty() {
        derived |= USER_FLAG_EXTRA_SIDS;
    }
    if !spec.resource_groups.is_empty() {
        derived |= USER_FLAG_RESOURCE_GROUPS;
    }
    w.u32(spec.user_flags.unwrap_or(derived));
    w.bytes(&spec.user_session_key);
    w.unicode_string_header(spec.logon_server.as_ref());
    w.unicode_string_header(spec.logon_domain_name.as_ref());
    w.pointer(domain.is_some());
    w.u32(0); // Reserved1
    w.u32(0);
    w.u32(spec.user_account_control);
    w.u32(spec.sub_auth_status);
    w.file_time(spec.last_successful_ilogon);
    w.file_time(spec.last_failed_ilogon);
    w.u32(spec.failed_ilogon_count);
    w.u32(0); // Reserved3
    w.u32(extra.len() as u32);
    w.pointer(!extra.is_empty());
    w.pointer(resource_domain.is_some());
    w.u32(spec.resource_groups.len() as u32);
    w.pointer(!spec.resource_groups.is_empty());

    // The referents, in the order their pointers were written.
    for text in texts {
        w.unicode_string_value(text.as_ref());
    }
    write_groups(&mut w, &spec.groups, DEFAULT_GROUP_ATTRIBUTES);
    w.unicode_string_value(spec.logon_server.as_ref());
    w.unicode_string_value(spec.logon_domain_name.as_ref());
    if let Some(sid) = &domain {
        w.conformant_sid(sid);
    }
    if !extra.is_empty() {
        w.u32(extra.len() as u32);
        for e in &spec.extra_sids {
            w.pointer(true);
            w.u32(e.attributes.unwrap_or(DEFAULT_GROUP_ATTRIBUTES));
        }
        for sid in &extra {
            w.conformant_sid(sid);
        }
    }
    if let Some(sid) = &resource_domain {
        w.conformant_sid(sid);
    }
    write_groups(&mut w, &spec.resource_groups, DEFAULT_RESOURCE_ATTRIBUTES);
    Ok(w.finish_marshalled())
}

/// PAC_CLIENT_INFO to write.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientInfoSpec {
    /// The INITIAL authentication time, the same in every service ticket
    /// of one TGT.
    pub client_id: FileTimeSpec,
    pub name: WideString,
}

/// Node's `encodeClientInfo()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_client_info(spec: &ClientInfoSpec) -> Vec<u8> {
    let mut w = Writer::new();
    w.file_time(spec.client_id);
    w.u16((spec.name.units().len() * 2) as u16);
    for unit in spec.name.units() {
        w.u16(*unit);
    }
    w.build()
}

/// UPN_DNS_INFO to write.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpnDnsSpec {
    pub upn: Option<WideString>,
    pub dns_domain_name: Option<WideString>,
    /// Either of these two makes the buffer the extended one.
    pub sam_name: Option<WideString>,
    pub sid: Option<String>,
    /// The account has no userPrincipalName; this one was made up.
    pub constructed_upn: bool,
}

/// Node's `encodeUpnDnsInfo()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_upn_dns_info(spec: &UpnDnsSpec) -> Krb5Result<Vec<u8>> {
    let extended = spec.sam_name.is_some() || spec.sid.is_some();
    let start = if extended { 20 } else { 12 };
    let mut body: Vec<u8> = Vec::new();
    // Where each part landed, as the (length, offset) pairs the header has.
    let mut placed: Vec<(u16, u16)> = Vec::new();
    let mut texts = vec![&spec.upn, &spec.dns_domain_name];
    if extended {
        texts.push(&spec.sam_name);
    }
    for text in texts {
        placed.push(match text {
            None => (0, 0),
            Some(text) => {
                let at = start + body.len();
                for unit in text.units() {
                    body.extend_from_slice(&unit.to_le_bytes());
                }
                ((text.units().len() * 2) as u16, at as u16)
            }
        });
    }
    if extended {
        placed.push(match sid_of(&spec.sid)? {
            None => (0, 0),
            Some(sid) => {
                let mut w = Writer::new();
                w.sid(&sid);
                let bytes = w.build();
                let at = start + body.len();
                body.extend_from_slice(&bytes);
                (bytes.len() as u16, at as u16)
            }
        });
    }
    let mut w = Writer::new();
    for (i, (length, offset)) in placed.iter().enumerate() {
        if i == 2 {
            w.u32(upn_dns_flags(spec, extended));
        }
        w.u16(*length);
        w.u16(*offset);
    }
    if !extended {
        w.u32(upn_dns_flags(spec, extended));
    }
    w.bytes(&body);
    Ok(w.build())
}

fn upn_dns_flags(spec: &UpnDnsSpec, extended: bool) -> u32 {
    let mut flags = 0;
    if spec.constructed_upn {
        flags |= UPN_DNS_FLAG_NO_UPN_ATTRIBUTE;
    }
    if extended {
        flags |= UPN_DNS_FLAG_EXTENDED;
    }
    flags
}

/// Node's `encodeAttributesInfo()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_attributes_info(flags: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(2); // FlagsLength, in BITS
    w.u32(flags);
    w.build()
}

/// Node's `encodeRequestorSid()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_requestor_sid(sid: &str) -> Krb5Result<Vec<u8>> {
    let mut w = Writer::new();
    w.sid(&Sid::parse(sid)?);
    Ok(w.build())
}

/// S4U_DELEGATION_INFO to write.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DelegationSpec {
    pub s4u2proxy_target: Option<WideString>,
    pub transited_services: Vec<Option<WideString>>,
}

/// Node's `encodeDelegationInfo()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_delegation_info(spec: &DelegationSpec) -> Vec<u8> {
    let services = &spec.transited_services;
    let mut w = Writer::new();
    w.type_marshalling_headers();
    w.pointer(true);
    w.unicode_string_header(spec.s4u2proxy_target.as_ref());
    w.u32(services.len() as u32);
    w.pointer(!services.is_empty());
    w.unicode_string_value(spec.s4u2proxy_target.as_ref());
    if !services.is_empty() {
        w.u32(services.len() as u32);
        for name in services {
            w.unicode_string_header(name.as_ref());
        }
        for name in services {
            w.unicode_string_value(name.as_ref());
        }
    }
    w.finish_marshalled()
}

/// A content buffer to put in a PAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub r#type: u32,
    pub bytes: Vec<u8>,
}

fn entry(r#type: u32, bytes: Vec<u8>) -> Entry {
    Entry { r#type, bytes }
}

/// A PACTYPE with every buffer placed, before it is signed: Node's
/// `assemblePac()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    pub bytes: Vec<u8>,
    /// The type and offset of each buffer.
    placed: Vec<(u32, usize)>,
}

/// Lays the buffers out, each START on the eight-byte boundary [MS-PAC]
/// section 2.4 requires.
#[tracing::instrument(level = "debug", skip_all)]
pub fn assemble_pac(entries: &[Entry]) -> Assembled {
    let mut offset = (8 + entries.len() * 16).next_multiple_of(8);
    let mut w = Writer::new();
    w.u32(entries.len() as u32);
    w.u32(0); // Version
    let mut placed = Vec::with_capacity(entries.len());
    for e in entries {
        w.u32(e.r#type);
        w.u32(e.bytes.len() as u32);
        w.u64(offset as u64);
        placed.push((e.r#type, offset));
        offset = (offset + e.bytes.len()).next_multiple_of(8);
    }
    let mut bytes = w.build();
    for e in entries {
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes.extend_from_slice(&e.bytes);
    }
    bytes.resize(offset, 0);
    Assembled { bytes, placed }
}

/// The keys and options a PAC is signed with.
#[derive(Debug, Clone)]
pub struct Signing {
    pub server_key: EncryptionKey,
    pub kdc_key: EncryptionKey,
    /// The EncTicketPart's DER with this PAC's ad-data as one zero byte;
    /// needed by the ticket signature, and only the caller has the ticket.
    pub ticket_bytes: Option<Vec<u8>>,
    pub include_ticket_signature: bool,
    pub include_extended_kdc_signature: bool,
    pub rodc_identifier: Option<u16>,
}

impl Signing {
    /// The signature buffers, empty, in the order they stand in the PAC.
    fn placeholders(&self) -> Krb5Result<Vec<Entry>> {
        let server = Enctype::by_id(self.server_key.etype)?;
        let kdc = Enctype::by_id(self.kdc_key.etype)?;
        let empty = |profile: &Enctype, rodc: Option<u16>| {
            let mut w = Writer::new();
            w.u32(profile.checksum_type as i32 as u32);
            w.zeros(profile.checksum_bytes);
            if let Some(id) = rodc {
                w.u16(id);
            }
            w.build()
        };
        let rodc = self.rodc_identifier;
        let mut out = Vec::new();
        if self.include_ticket_signature {
            out.push(entry(bt::TICKET_CHECKSUM, empty(kdc, rodc)));
        }
        if self.include_extended_kdc_signature {
            out.push(entry(bt::EXTENDED_KDC_CHECKSUM, empty(kdc, rodc)));
        }
        out.push(entry(bt::SERVER_CHECKSUM, empty(server, None)));
        out.push(entry(bt::KDC_CHECKSUM, empty(kdc, rodc)));
        Ok(out)
    }
}

/// The signing pass, shared by [`build_pac`] and [`resign_pac`] so the two
/// cannot disagree about the order: Node's `signAssembled()`.
///
/// CPU work: up to four keyed checksums.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_assembled(
    assembled: Assembled,
    signing: &Signing,
) -> Krb5Result<Vec<u8>> {
    let server = Enctype::by_id(signing.server_key.etype)?;
    let kdc = Enctype::by_id(signing.kdc_key.etype)?;
    let Assembled { mut bytes, placed } = assembled;
    let signature_at =
        |t: u32| placed.iter().find(|(p, _)| *p == t).map(|(_, at)| at + 4);
    let write = |bytes: &mut Vec<u8>, t: u32, sig: &[u8]| match signature_at(t)
    {
        Some(at) => {
            bytes[at..at + sig.len()].copy_from_slice(sig);
            Ok(())
        }
        None => refuse(format!(
            "krb5: no {} buffer to write into",
            buffer_type_name(t)
        )),
    };
    let kdc_sign = |data: &[u8]| {
        kdc.checksum(&signing.kdc_key.key, KERB_NON_KERB_CKSUM_SALT, data)
    };
    if signature_at(bt::TICKET_CHECKSUM).is_some() {
        // An empty Uint8Array is truthy in Node, so only absence refuses.
        let Some(ticket) = &signing.ticket_bytes else {
            return refuse(
                "krb5: a ticket signature was asked for but no \
                 EncTicketPart bytes were supplied to compute it over. It \
                 covers the DER of the ticket with this PAC's ad-data \
                 replaced by a single zero byte, which the caller has to \
                 build.",
            );
        };
        write(&mut bytes, bt::TICKET_CHECKSUM, &kdc_sign(ticket)?)?;
    }
    if signature_at(bt::EXTENDED_KDC_CHECKSUM).is_some() {
        let sig = kdc_sign(&bytes)?;
        write(&mut bytes, bt::EXTENDED_KDC_CHECKSUM, &sig)?;
    }
    let server_sig = server.checksum(
        &signing.server_key.key,
        KERB_NON_KERB_CKSUM_SALT,
        &bytes,
    )?;
    write(&mut bytes, bt::SERVER_CHECKSUM, &server_sig)?;
    write(&mut bytes, bt::KDC_CHECKSUM, &kdc_sign(&server_sig)?)?;
    Ok(bytes)
}

/// The contents of a PAC to mint.
#[derive(Debug, Clone, Default)]
pub struct PacSpec {
    pub logon_info: LogonInfoSpec,
    pub client_info: ClientInfoSpec,
    pub upn_dns: Option<UpnDnsSpec>,
    /// A caller with no claims passes `None` and gets no buffer, never an
    /// empty set.
    pub client_claims: Option<ClaimsSpec>,
    pub attributes: Option<u32>,
    pub requestor_sid: Option<String>,
    pub delegation_info: Option<DelegationSpec>,
}

/// Mints a signed PAC: Node's `buildPac()`.
///
/// CPU work: it signs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn build_pac(spec: &PacSpec, signing: &Signing) -> Krb5Result<Vec<u8>> {
    let signatures = signing.placeholders()?;
    let mut entries = vec![
        entry(bt::LOGON_INFO, encode_logon_info(&spec.logon_info)?),
        entry(bt::CLIENT_INFO, encode_client_info(&spec.client_info)),
    ];
    if let Some(upn) = &spec.upn_dns {
        entries.push(entry(bt::UPN_DNS_INFO, encode_upn_dns_info(upn)?));
    }
    if let Some(claims) = &spec.client_claims {
        entries.push(entry(
            bt::CLIENT_CLAIMS,
            encode_claims_set_metadata(claims)?,
        ));
    }
    if let Some(flags) = spec.attributes {
        entries.push(entry(bt::ATTRIBUTES_INFO, encode_attributes_info(flags)));
    }
    if let Some(sid) = spec.requestor_sid.as_deref().filter(|s| !s.is_empty()) {
        entries.push(entry(bt::REQUESTOR_SID, encode_requestor_sid(sid)?));
    }
    if let Some(info) = &spec.delegation_info {
        entries.push(entry(bt::DELEGATION_INFO, encode_delegation_info(info)));
    }
    entries.extend(signatures);
    sign_assembled(assemble_pac(&entries), signing)
}

/// What a re-sign does with the client's claims: three cases, because
/// "say nothing about them" and "remove them" are different requests.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum ClaimsChange {
    /// Carried as they came, byte for byte.
    #[default]
    Keep,
    Remove,
    Replace(ClaimsSpec),
}

/// Re-signs a PAC somebody else minted, its contents byte-identical: Node's
/// `resignPac()`. The device claims are always carried; the delegation
/// information is replaced when one is given.
///
/// CPU work: it signs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resign_pac(
    pac: &[u8],
    claims: &ClaimsChange,
    delegation: Option<&DelegationSpec>,
    signing: &Signing,
) -> Krb5Result<Vec<u8>> {
    let existing = Pac::parse(pac)?;
    let signatures = signing.placeholders()?;
    let mut entries: Vec<Entry> = existing
        .buffers
        .into_iter()
        .filter(|b| !is_signature_buffer(b.r#type))
        .filter_map(|b| Some(entry(b.r#type, b.bytes?)))
        .collect();
    if entries.is_empty() {
        return refuse("krb5: this PAC has no content buffers to re-sign");
    }
    if *claims != ClaimsChange::Keep {
        let old = entries.iter().position(|e| e.r#type == bt::CLIENT_CLAIMS);
        entries.retain(|e| e.r#type != bt::CLIENT_CLAIMS);
        if let ClaimsChange::Replace(spec) = claims {
            // Where the old one was, or after the (last) UPN_DNS_INFO,
            // which is where build_pac() puts it.
            let at = old
                .or_else(|| {
                    entries
                        .iter()
                        .rposition(|e| e.r#type == bt::UPN_DNS_INFO)
                        .map(|i| i + 1)
                })
                .unwrap_or(entries.len())
                .min(entries.len());
            entries.insert(
                at,
                entry(bt::CLIENT_CLAIMS, encode_claims_set_metadata(spec)?),
            );
        }
    }
    if let Some(info) = delegation {
        entries.retain(|e| e.r#type != bt::DELEGATION_INFO);
        entries.push(entry(bt::DELEGATION_INFO, encode_delegation_info(info)));
    }
    entries.extend(signatures);
    sign_assembled(assemble_pac(&entries), signing)
}

/// A PAC as a ticket carries it: ad-type 128 INSIDE ad-type 1, which is not
/// optional. Node's `wrapPacAsAuthorizationData()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wrap_pac_as_authorization_data(pac: &[u8]) -> Vec<AuthorizationEntry> {
    vec![AuthorizationEntry {
        r#type: ad_type::IF_RELEVANT,
        data: enc_authorization_data(&[AuthorizationEntry {
            r#type: ad_type::WIN2K_PAC,
            data: pac.to_vec(),
        }]),
    }]
}
