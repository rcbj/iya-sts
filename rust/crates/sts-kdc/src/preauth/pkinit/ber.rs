// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One BER value read into its parts, for the CMS a client sends: definite
//! and indefinite lengths, and octet strings in pieces. What is signed is
//! kept as the bytes that arrived.

use sts_crypto::der_lite::oid_string;

/// Deeper than any CMS structure, and shallow enough for any stack.
const MAX_DEPTH: usize = 40;

pub(super) const BOOLEAN: u32 = 1;
pub(super) const INTEGER: u32 = 2;
pub(super) const BIT_STRING: u32 = 3;
pub(super) const OCTET_STRING: u32 = 4;
const NULL: u32 = 5;
pub(super) const OID: u32 = 6;
pub(super) const SEQUENCE: u32 = 16;
pub(super) const SET: u32 = 17;

/// One element, with the elements inside it where it is constructed.
#[derive(Debug, Clone)]
pub(super) struct Ber<'a> {
    pub class: u8,
    pub number: u32,
    pub constructed: bool,
    /// The whole encoding.
    pub raw: &'a [u8],
    /// A primitive element's content; empty in a constructed one.
    pub content: &'a [u8],
    pub kids: Vec<Ber<'a>>,
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = input.split_at_checked(n)?;
    *input = rest;
    Some(head)
}

/// What a primitive of a type may hold. Universal 0 is the mark that ends
/// an indefinite length, and never an element.
fn well_formed(number: u32, content: &[u8]) -> bool {
    match number {
        0 => false,
        BIT_STRING => content.first().is_some_and(|unused| *unused < 8),
        NULL => content.is_empty(),
        OID => content.last().is_some_and(|b| b & 0x80 == 0),
        _ => true,
    }
}

fn element<'a>(input: &mut &'a [u8], depth: usize) -> Option<Ber<'a>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let whole = *input;
    let first = take(input, 1)?[0];
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        number = 0;
        loop {
            let b = take(input, 1)?[0];
            number = number.checked_mul(128)? | u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let constructed = first & 0x20 != 0;
    let length = take(input, 1)?[0];
    let mut kids = Vec::new();
    let mut content: &[u8] = &[];
    if length == 0x80 {
        if !constructed {
            return None;
        }
        while !input.starts_with(&[0, 0]) {
            kids.push(element(input, depth + 1)?);
        }
        take(input, 2)?;
    } else {
        let n = if length < 0x80 {
            usize::from(length)
        } else {
            let octets = take(input, usize::from(length & 0x7f))?;
            octets.iter().try_fold(0usize, |n, b| {
                n.checked_mul(256)?.checked_add(usize::from(*b))
            })?
        };
        let mut inside = take(input, n)?;
        if constructed {
            while !inside.is_empty() {
                kids.push(element(&mut inside, depth + 1)?);
            }
        } else {
            content = inside;
        }
    }
    let whole_type = match (first >> 6, constructed) {
        (0, false) => well_formed(number, content),
        (0, true) => number != 0,
        _ => true,
    };
    if !whole_type {
        return None;
    }
    Some(Ber {
        class: first >> 6,
        number,
        constructed,
        raw: &whole[..whole.len() - input.len()],
        content,
        kids,
    })
}

impl<'a> Ber<'a> {
    /// The one value these bytes are, and nothing after it.
    // A hot path: per element; no span.
    pub(super) fn one(bytes: &'a [u8]) -> Option<Ber<'a>> {
        let mut rest = bytes;
        element(&mut rest, 0).filter(|_| rest.is_empty())
    }

    // A hot path: per element; no span.
    pub(super) fn is(&self, number: u32) -> bool {
        self.class == 0 && self.number == number
    }

    // A hot path: per element; no span.
    pub(super) fn is_context(&self, number: u32) -> bool {
        self.class == 2 && self.number == number
    }

    /// An OBJECT IDENTIFIER, dotted.
    // A hot path: per element; no span.
    pub(super) fn oid(&self) -> Option<String> {
        (self.is(OID) && !self.constructed)
            .then(|| oid_string(self.content))
            .flatten()
    }

    /// An octet string's octets, its pieces joined.
    // A hot path: per element; no span.
    pub(super) fn octets(&self) -> Vec<u8> {
        if self.constructed {
            self.kids.iter().flat_map(Ber::octets).collect()
        } else {
            self.content.to_vec()
        }
    }

    /// The OID an AlgorithmIdentifier begins with.
    // A hot path: per element; no span.
    pub(super) fn algorithm(&self) -> Option<String> {
        self.kids.first()?.oid()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test

    use super::*;

    #[test]
    fn both_length_forms_say_the_same() {
        let definite = [0x30, 5, 0x24, 3, 4, 1, 7];
        let indefinite = [0x30, 0x80, 0x24, 0x80, 4, 1, 7, 0, 0, 0, 0];
        for bytes in [&definite[..], &indefinite[..]] {
            let one = Ber::one(bytes).unwrap();
            assert_eq!(one.raw, bytes);
            assert_eq!(one.kids[0].octets(), [7]);
        }
    }

    #[test]
    fn what_is_not_one_value_is_none() {
        for bytes in [
            &[][..],
            &[0x30],
            &[4, 2, 0],
            &[4, 0x80, 0, 0],
            &[4, 1, 0, 0],
            &[0x30, 0x80, 4, 0],
            &[0, 0],
            &[0x20, 0],
            &[3, 0],
            &[3, 2, 8, 0],
            &[5, 1, 0],
            &[6, 0],
            &[6, 2, 0x2a, 0x86],
            &[4, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(Ber::one(bytes).is_none(), "{bytes:?}");
        }
        assert!(Ber::one(&[0x30, 0x80].repeat(100_000)).is_none());
    }
}
