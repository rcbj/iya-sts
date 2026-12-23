// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The one LDAP operation this service is a client of: a base-object search
//! for the CRL or certificate an `ldap:` URL names (RFC 4516). Anonymous,
//! one search to a connection, and a referral is answered, never followed.
//!
//! The reader is strict: the bytes are a stranger's, so a length runs past
//! nothing, and anything else is an answer that cannot be read.

use sts_ldap::dn::Dn;
use sts_ldap::filter::Filter;
use sts_ldap::message::{Message, Operation, SearchRequest};
use sts_trust::ports::{LdapAttributes, LdapOutcome, LdapRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::Connection;

const SEARCH_ID: i32 = 1;

/// The request, as it is written.
#[tracing::instrument(level = "debug", skip_all, fields(dn = %asked.dn))]
pub fn search_request(asked: &LdapRequest) -> Result<Vec<u8>, String> {
    let words = |what: &str, e: sts_ldap::fault::Fault| {
        format!("the search could not be sent: its {what}: {e:?}")
    };
    let seconds = asked.timeout.as_millis().div_ceil(1000).max(1);
    Message {
        message_id: SEARCH_ID,
        operation: Operation::Search(SearchRequest {
            base_object: Dn::parse(&asked.dn).map_err(|e| words("DN", e))?,
            scope: 0,
            deref_aliases: 0,
            size_limit: 1,
            time_limit: i32::try_from(seconds).unwrap_or(i32::MAX),
            types_only: false,
            filter: Filter::parse(&asked.filter)
                .map_err(|e| words("filter", e))?,
            attributes: asked.attributes.clone(),
        }),
        controls: Vec::new(),
    }
    .to_ber()
    .map_err(|e| words("encoding", e))
}

/// One element: its tag and value, and what follows it. `None` where the
/// bytes do not hold it whole.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        // LDAP has no indefinite length (RFC 4511 section 5.1).
        if !(1..=4).contains(&count) || rest.len() < count {
            return None;
        }
        let (length, rest) = rest.split_at(count);
        let length = length
            .iter()
            .fold(0usize, |sum, b| (sum << 8) | usize::from(*b));
        (length, rest)
    };
    (rest.len() >= length).then(|| {
        let (value, rest) = rest.split_at(length);
        (tag, value, rest)
    })
}

/// An element that must be of one tag.
fn of_tag(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    element(bytes)
        .filter(|(found, _, _)| *found == tag)
        .map(|(_, value, rest)| (value, rest))
}

/// Every element of a value, each of one tag.
fn all_of(mut bytes: &[u8], tag: u8) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (value, rest) = of_tag(bytes, tag)?;
        out.push(value);
        bytes = rest;
    }
    Some(out)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A SearchResultEntry's attributes.
fn entry_of(value: &[u8]) -> Option<LdapAttributes> {
    let (_name, rest) = of_tag(value, 0x04)?;
    let (attributes, _) = of_tag(rest, 0x30)?;
    all_of(attributes, 0x30)?
        .into_iter()
        .map(|one| {
            let (kind, rest) = of_tag(one, 0x04)?;
            let (values, _) = of_tag(rest, 0x31)?;
            let values = all_of(values, 0x04)?;
            Some((text(kind), values.into_iter().map(<[u8]>::to_vec).collect()))
        })
        .collect()
}

/// One response, folded into what was read before it.
fn answered(
    message: &[u8],
    entries: &mut Vec<LdapAttributes>,
) -> Option<Option<LdapOutcome>> {
    let (id, rest) = of_tag(message, 0x02)?;
    let (operation, value, _) = element(rest)?;
    match operation {
        // An unsolicited notification has the id 0: the server is closing.
        _ if id.iter().all(|b| *b == 0) => Some(Some(LdapOutcome::Failed(
            "the server closed the connection".to_string(),
        ))),
        0x64 => {
            entries.push(entry_of(value)?);
            Some(None)
        }
        0x73 => Some(Some(LdapOutcome::Referred(
            all_of(value, 0x04)?.into_iter().map(text).collect(),
        ))),
        0x65 => {
            let (status, rest) = of_tag(value, 0x0a)?;
            let (_matched, rest) = of_tag(rest, 0x04)?;
            let (said, rest) = of_tag(rest, 0x04)?;
            let status = status
                .iter()
                .fold(0i64, |sum, b| (sum << 8 | i64::from(*b)) & 0xffff);
            Some(Some(match status {
                0 => LdapOutcome::Done {
                    status,
                    entries: std::mem::take(entries),
                },
                // A referral of the whole search (section 4.1.10).
                10 => LdapOutcome::Referred(
                    of_tag(rest, 0xa3)
                        .and_then(|(uris, _)| all_of(uris, 0x04))
                        .unwrap_or_default()
                        .into_iter()
                        .map(text)
                        .collect(),
                ),
                _ if said.is_empty() => LdapOutcome::SearchFailed(format!(
                    "the server answered with the result code {status}"
                )),
                _ => LdapOutcome::SearchFailed(text(said)),
            }))
        }
        _ => None,
    }
}

/// Asks, and reads until the search is done; the caller bounds the time.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn search(
    mut connection: Connection,
    request: &[u8],
    cap: usize,
) -> LdapOutcome {
    if let Err(e) = connection.write_all(request).await {
        return LdapOutcome::Failed(e.to_string());
    }
    let mut held: Vec<u8> = Vec::new();
    let mut entries = Vec::new();
    let mut read = 0usize;
    let mut part = vec![0u8; 16 * 1024];
    loop {
        while let Some((tag, message, rest)) = element(&held) {
            let left = rest.len();
            let answer = (tag == 0x30)
                .then(|| answered(message, &mut entries))
                .flatten();
            match answer {
                Some(Some(done)) => return done,
                Some(None) => {}
                None => {
                    return LdapOutcome::Failed(
                        "the server's answer cannot be read".to_string(),
                    )
                }
            }
            held.drain(..held.len() - left);
        }
        match connection.read(&mut part).await {
            Ok(0) => {
                return LdapOutcome::Failed(
                    "the server closed the connection".to_string(),
                )
            }
            Ok(n) => {
                read += n;
                if read > cap {
                    return LdapOutcome::TooLarge;
                }
                held.extend_from_slice(&part[..n]);
            }
            Err(e) => return LdapOutcome::Failed(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x82];
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn message(operation: u8, value: &[u8]) -> Vec<u8> {
        [vec![0x02, 0x01, 0x01], tlv(operation, value)].concat()
    }

    #[test]
    fn an_entry_and_its_end_are_read() {
        let values = tlv(0x31, &tlv(0x04, b"crl"));
        let one = tlv(0x30, &[tlv(0x04, b"cRL;binary"), values].concat());
        let entry = [tlv(0x04, b"cn=ca"), tlv(0x30, &one)].concat();
        let mut entries = Vec::new();
        assert_eq!(answered(&message(0x64, &entry), &mut entries), Some(None));
        let done = [&[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00][..]].concat();
        assert_eq!(
            answered(&message(0x65, &done), &mut entries),
            Some(Some(LdapOutcome::Done {
                status: 0,
                entries: vec![vec![(
                    "cRL;binary".to_string(),
                    vec![b"crl".to_vec()]
                )]],
            }))
        );
    }

    #[test]
    fn a_length_past_the_end_is_nothing() {
        for bytes in [
            &[][..],
            &[0x30],
            &[0x30, 0x80],
            &[0x30, 0x05, 0x01],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00],
            &[0x30, 0x85, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(element(bytes), None, "{bytes:?}");
        }
        let mut entries = Vec::new();
        assert_eq!(answered(&message(0x64, &[0x04]), &mut entries), None);
    }
}
