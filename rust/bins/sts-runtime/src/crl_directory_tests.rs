// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The lists in the directory (`tests/crl_directory_publication.js`): what
//! the address in a certificate names is there, in the realm it names, and
//! is what the authority signs now.

#![allow(clippy::unwrap_used)] // tests

use sts_core::counters::CounterFuture;
use sts_pki::status::crl::CrlDocument;

use super::*;
use crate::stack::Stack;

async fn started(publish: bool, units: bool) -> Stack {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": units },
                "pki": { "publishCrlToDirectory": publish },
                // Its own refresh would write beside the tests'.
                "scheduler": { "enabled": false } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    stack
}

/// The list at an authority's address, by the realm the address is in.
fn list_at(stack: &Stack, realm: &str, of: (&str, &str)) -> Option<Vec<u8>> {
    let dn = stack.pki.get().unwrap().crl_dn(of.0, of.1);
    stack.admin.dir.reload();
    stack.admin.dir.with(|t| held(t, realm, &dn))
}

fn is_current(stack: &Stack, of: (&str, &str), list: &[u8]) -> bool {
    let authority = stack.pki.get().unwrap();
    authority.crl_is_current(of.0, of.1, list, Utc::now())
}

#[tokio::test]
async fn every_authority_has_its_list_where_its_certificates_say() {
    for units in [false, true] {
        let stack = started(true, units).await;
        let none = serde_json::Map::new();
        let made = stack.lifecycle.create("acme", "", "", "", &none, false);
        assert!(made.is_ok());
        let authority = stack.pki.get().unwrap();
        authority.ensure_scope("acme").unwrap();
        let known = authority.known_scopes();
        let all = authority.authorities(&known).len();
        let publish =
            |unless| stack.crls.publish_lists(&known, unless, &|| true);
        let first = publish(true).await.unwrap();
        assert_eq!((first.written, first.kept), (all, 0));
        for (realm, of) in [
            ("default", (SERVICE_SCOPE, "root")),
            ("default", (PROCESS_SCOPE, "intermediate")),
            ("default", ("default", "intermediate")),
            ("acme", ("acme", "intermediate")),
        ] {
            let list = list_at(&stack, realm, of).unwrap();
            assert!(is_current(&stack, of, &list), "{of:?}");
        }
        let elsewhere = list_at(&stack, "default", ("acme", "intermediate"));
        assert_eq!(elsewhere, None);
        // Nothing changed: nothing is written. The refresh writes them all.
        let again = publish(true).await.unwrap();
        assert_eq!((again.written, again.kept), (0, all));
        let refreshed = publish(false).await.unwrap();
        assert_eq!((refreshed.written, refreshed.kept), (all, 0));
        stack.stop().await;
    }
}

#[tokio::test]
async fn a_revocation_is_in_the_directory_a_moment_later() {
    let stack = started(true, true).await;
    let following = tokio::spawn(stack.crls.clone().follow());
    let of = ("default", "acme");
    let there = |serial: &'static str| {
        let stack = &stack;
        async move {
            for _ in 0..600 {
                let list = list_at(stack, "default", of);
                let list = list.filter(|l| is_current(stack, of, l));
                let revoked = list.is_some_and(|l| {
                    CrlDocument::parse(&l).is_ok()
                        && l.windows(3).any(|w| w == serial.as_bytes())
                });
                if revoked {
                    return true;
                }
                a_moment().await;
            }
            false
        }
    };
    let authority = stack.pki.get().unwrap();
    // The serials are three letters, found in the list as they are.
    authority
        .revoke("default", "acme", "616263", None, "", "")
        .unwrap();
    assert!(there("abc").await);
    // One after the first pass, which only the change can bring.
    authority
        .revoke("default", "acme", "646566", None, "", "")
        .unwrap();
    assert!(there("def").await);
    following.abort();
    stack.stop().await;
}

async fn a_moment() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn switched_off_it_writes_nothing() {
    let stack = started(false, true).await;
    let known = stack.crls.known();
    let done = stack
        .crls
        .publish_lists(&known, false, &|| true)
        .await
        .unwrap();
    assert_eq!(done, Published::default());
    let list = list_at(&stack, "default", (SERVICE_SCOPE, "root"));
    assert_eq!(list, None);
    stack.stop().await;
}

/// Another node took the number, and then a store that cannot be asked.
struct Taken(Mutex<Vec<Advance>>);

impl Counters for Taken {
    fn advance<'a>(
        &'a self,
        _scope: &'a str,
        _key: &'a str,
        _value: i64,
        _realm: &'a str,
    ) -> CounterFuture<'a> {
        let next = self.0.lock().unwrap().pop();
        Box::pin(async move { next.unwrap() })
    }
}

#[tokio::test]
async fn a_number_is_above_every_other_nodes_or_is_not_given() {
    let stack = started(true, true).await;
    let authority = stack.pki.get().unwrap();
    // An hour ahead of this node's clock.
    let theirs = Utc::now().timestamp_millis() + 3_600_000;
    let numbers = CrlNumbers::new(Arc::new(Taken(Mutex::new(vec![
        Advance::Unproved("no store".to_string()),
        Advance::Ok,
        Advance::Behind(theirs),
    ]))));
    let ours = numbers.agreed(authority, "default", "acme").await;
    assert_eq!(ours.unwrap(), theirs + 1);
    let refused = numbers.agreed(authority, "default", "acme").await;
    assert_eq!(refused.unwrap_err().code, codes::STS_PKI_0185);
    stack.stop().await;
}
