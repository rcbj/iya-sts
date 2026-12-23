// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `helpers.holdsSigningKey()`: a certificate of a key that this process
//! signs with, in any realm, is told from a partner's.

#![allow(clippy::unwrap_used)]

use sts_store::key_sets::{generate_key_set, KeySets};

#[tokio::test]
async fn a_realms_own_signing_keys_are_known_and_no_others() {
    let sets = KeySets::ephemeral();
    let elsewhere = generate_key_set(0).unwrap();
    let theirs = elsewhere["certPem"].as_str().unwrap();
    assert!(!sets.holds_signing_key(theirs), "no set has been made");

    let own = sets.open_or_make("acme").await.unwrap().blob;
    assert!(sets.holds_signing_key(own["certPem"].as_str().unwrap()));
    let xml = own["xmlKey"]["certPem"].as_str().unwrap();
    assert!(sets.holds_signing_key(xml));
    assert!(!sets.holds_signing_key(theirs));
    assert!(!sets.holds_signing_key("not a certificate"));
}
