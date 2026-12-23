// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `cluster/cluster_claims.js` over a store: two processes that are not a
//! cluster still share the claims of the database they are on
//! (`clusterStore()` asks for a driver, not for a cluster), and a look at a
//! claim is not a claim.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::Arc;

use sts_cluster::membership::{MemoryClusterStore, StoreClaims};
use sts_cluster::scheduler::{ClaimRefused, Claims};

fn two() -> [Arc<StoreClaims>; 2] {
    let store = MemoryClusterStore::new(Arc::new(|| 1_800_000_000_000.0));
    ["a", "b"].map(|origin| StoreClaims::new(store.clone(), origin))
}

#[tokio::test]
async fn two_processes_on_one_store_share_every_claim() {
    let [a, b] = two();
    let mine = a.claim("oauth.code", "c", "", 60_000.0).await.unwrap();
    assert!(matches!(
        b.claim("oauth.code", "c", "", 60_000.0).await,
        Err(ClaimRefused::Held)
    ));
    // Another realm's is another value.
    b.claim("oauth.code", "c", "acme", 60_000.0).await.unwrap();
    a.release(&mine.handle).await;
    b.claim("oauth.code", "c", "", 60_000.0).await.unwrap();
}

#[tokio::test]
async fn a_look_makes_no_claim() {
    let [a, b] = two();
    let scope = "oauth.refresh-family-revoked";
    for one in [&a, &b, &a] {
        assert_eq!(one.is_claimed(scope, "f", "").await, Ok(false));
    }
    a.claim(scope, "f", "", 60_000.0).await.unwrap();
    assert_eq!(b.is_claimed(scope, "f", "").await, Ok(true));
    assert_eq!(b.is_claimed(scope, "f", "acme").await, Ok(false));
}
