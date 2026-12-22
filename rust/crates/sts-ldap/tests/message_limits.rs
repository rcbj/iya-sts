// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A client that has not bound cannot make this process hold what it sends
//! (#2220): a message's declared length is refused from its header.

#![allow(clippy::unwrap_used)] // tests

use sts_ldap::{
    Connection, Event, FrontOptions, MessageLimits, Refusal, Refused,
};

const LIMITS: MessageLimits = MessageLimits {
    bound: 1000,
    unbound: 100,
};

fn connection() -> Connection {
    Connection::new(FrontOptions::default())
}

fn refused(c: &mut Connection, bytes: &[u8]) -> Option<Refusal> {
    match c.read(bytes, &LIMITS).as_slice() {
        [Event::Refused(r)] => Some(*r),
        _ => None,
    }
}

#[test]
fn a_length_over_the_limit_is_refused_before_it_is_kept() {
    let mut c = connection();
    // One octet at a time, so the header is whole only at the last.
    for octet in [0x30, 0x84, 0xff, 0xff, 0xff] {
        assert_eq!(refused(&mut c, &[octet]), None);
    }
    assert_eq!(
        refused(&mut c, &[0xff]),
        Some(Refusal {
            code: sts_core::errors::codes::STS_LDAP_0227,
            why: Refused::TooLong {
                declared: 0xffff_ffff + 6
            },
            limit: 100,
            bound: false,
        })
    );
    assert_eq!(c.pending(), 0);
    assert!(c.is_closed());
    assert!(c.read(&[0x30], &LIMITS).is_empty(), "and it reads no more");
}

#[test]
fn every_header_that_cannot_be_bounded_is_refused() {
    for (bytes, why) in [
        (&[0x30u8, 0x80][..], Refused::Indefinite),
        (&[0x30, 0x87], Refused::TooLong { declared: u64::MAX }),
        (&[0x31, 0x84], Refused::NotLdap),
        (&[0x00], Refused::NotLdap),
    ] {
        assert_eq!(refused(&mut connection(), bytes).unwrap().why, why);
    }
}

#[test]
fn a_bind_raises_the_limit_and_messages_within_it_pass() {
    // An unbind request, padded by nothing: seven bytes, twice in one read.
    let unbind = [0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00];
    let mut c = connection();
    let twice = [unbind, unbind].concat();
    assert_eq!(c.read(&twice, &LIMITS).len(), 2);
    // A second message in the same read is measured too.
    let mut late = unbind.to_vec();
    late.extend([0x30, 0x82, 0x01, 0x00]);
    assert!(refused(&mut c, &late).is_some());
    let mut c = connection();
    c.set_bound(true);
    assert_eq!(refused(&mut c, &[0x30, 0x82, 0x01, 0x00]), None);
    assert_eq!(c.pending(), 4);
}
