// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LARGEST LDAP MESSAGE A CLIENT MAY SEND, DECIDED FROM ITS HEADER
//! (#2220): `ldap/ldap_message_guard.ts`.
//!
//! The parser keeps a connection's bytes until as many have arrived as the
//! message's BER header declares, and a header that declares four gigabytes
//! is six bytes. So each message's tag and length are read from the stream
//! first, and a declared length over the limit closes the connection before
//! any of the message is kept.
//!
//! TWO LIMITS. Before a bind the only messages a client has any business
//! sending are a bind, StartTLS and a root DSE search; after it an add or a
//! modify may carry a photograph, a chain or a group's members. What is
//! counted is the whole message: the tag, the length octets and the
//! content. BER's indefinite length is refused too: RFC 4511 section 5.1
//! allows only the definite form, and it has no length to bound.
//!
//! A first octet that is not a SEQUENCE is refused too: every LDAPMessage
//! is one (RFC 4511 section 4.1.1), and this crate's parser would take any
//! outer tag.

use sts_core::errors::{codes, ErrorCode};

/// The two limits, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageLimits {
    /// `ldap.maxMessageBytes`: once the connection has bound.
    pub bound: u64,
    /// `ldap.maxMessageBytesBeforeBind`; never more than `bound` in effect.
    pub unbound: u64,
}

impl MessageLimits {
    /// The limit for one message.
    // A hot path (every message of every connection): no span.
    pub fn for_connection(&self, bound: bool) -> u64 {
        if bound {
            self.bound
        } else {
            self.unbound.min(self.bound)
        }
    }
}

/// Why a message was refused; every reason is one code,
/// [`Refused::code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// It declared this many bytes (`u64::MAX` for a length no limit
    /// admits).
    TooLong { declared: u64 },
    /// BER's indefinite length.
    Indefinite,
    /// The first octet is not an LDAPMessage's SEQUENCE.
    NotLdap,
}

impl Refused {
    /// `STS-LDAP-0227`, whichever limit or form it broke.
    #[tracing::instrument(level = "debug")]
    pub fn code(self) -> ErrorCode {
        codes::STS_LDAP_0227
    }
}

/// A message refused, and the limit it met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub why: Refused,
    pub limit: u64,
    pub bound: bool,
}

/// Reads the header of each message a client sends. `header` holds the
/// octets of one not yet whole; `remaining` is what is left of a message
/// already passed.
#[derive(Debug, Default)]
pub struct MessageGuard {
    header: Vec<u8>,
    remaining: u64,
}

impl MessageGuard {
    /// `feed(chunk, bound)`: one read, or the refusal of a message in it.
    // A hot path (every read of every connection): no span.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        bound: bool,
        limits: &MessageLimits,
    ) -> Result<(), Refusal> {
        let limit = limits.for_connection(bound);
        let refuse = |why: Refused| {
            Err(Refusal {
                code: why.code(),
                why,
                limit,
                bound,
            })
        };
        let mut rest = chunk;
        while let Some((&octet, after)) = rest.split_first() {
            if self.remaining > 0 {
                let step = usize::try_from(self.remaining)
                    .unwrap_or(usize::MAX)
                    .min(rest.len());
                self.remaining -= step as u64;
                rest = rest.get(step..).unwrap_or_default();
                continue;
            }
            self.header.push(octet);
            rest = after;
            if self.header.first() != Some(&0x30) {
                return refuse(Refused::NotLdap);
            }
            let Some(&first) = self.header.get(1) else {
                continue;
            };
            if first == 0x80 {
                return refuse(Refused::Indefinite);
            }
            let content = if first < 0x80 {
                u64::from(first)
            } else {
                let octets = usize::from(first & 0x7f);
                if octets > 6 {
                    // More than 2^48 bytes, which no limit admits.
                    return refuse(Refused::TooLong { declared: u64::MAX });
                }
                let Some(length) = self.header.get(2..2 + octets) else {
                    continue;
                };
                length.iter().fold(0, |n, o| n * 256 + u64::from(*o))
            };
            let total = self.header.len() as u64 + content;
            if total > limit {
                return refuse(Refused::TooLong { declared: total });
            }
            self.header.clear();
            self.remaining = content;
        }
        Ok(())
    }
}
