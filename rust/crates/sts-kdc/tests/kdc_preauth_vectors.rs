// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Kerberos pre-authentication against Node: `kdc-preauth-node.json`,
//! which `tests/tools/kdc-preauth-vectors.js` writes from
//! `kerberos/krb5_fast.ts` and `kerberos/krb5_pkinit.ts` through `tests/tools/crypto-vectors.js`.
//!
//! What is sealed has a random confounder, so a sealed answer is compared
//! opened, under the key and the usage Node sealed it with.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; unset, these
//! tests say so and pass.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::{json, Value as Json};
use sts_kerberos::primitives::from_hex;

#[path = "kdc_preauth_vectors/cards.rs"]
mod cards;
#[path = "kdc_preauth_vectors/fast.rs"]
mod fast;
#[path = "kdc_preauth_vectors/once.rs"]
mod once;
#[path = "kdc_preauth_vectors/pkinit.rs"]
mod pkinit;
#[path = "kdc_preauth_vectors/world.rs"]
mod world;

fn vectors(section: &str) -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: {section} not compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("kdc-preauth-node.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not there: {section} not compared", path.display());
        return None;
    };
    let mut all: Json = serde_json::from_str(&text).unwrap();
    Some(all[section].take())
}

/// What was compared, and what disagreed: every row is looked at before the
/// test fails, so one run shows the whole of a defect.
#[derive(Default)]
struct Tally {
    compared: usize,
    wrong: Vec<String>,
}

impl Tally {
    fn check(&mut self, what: &str, rust: Json, node: &Json) {
        self.compared += 1;
        if rust != *node {
            self.wrong
                .push(format!("{what}\n  rust {rust}\n  node {node}"));
        }
    }

    fn finish(self, section: &str) {
        println!("{section}: {} compared", self.compared);
        assert!(self.compared > 0, "{section}: nothing was compared");
        let shown: Vec<String> = self
            .wrong
            .iter()
            .take(6)
            .map(|w| w.chars().take(2000).collect())
            .collect();
        assert!(
            self.wrong.is_empty(),
            "{section}: {} of {} disagree:\n{}",
            self.wrong.len(),
            self.compared,
            shown.join("\n")
        );
    }
}

fn list(v: &Json) -> &Vec<Json> {
    v.as_array().unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn text(v: &Json) -> String {
    v.as_str().unwrap().to_string()
}

fn strings(v: &Json) -> Vec<String> {
    list(v).iter().map(text).collect()
}

fn ints(v: &Json) -> Vec<i64> {
    list(v).iter().map(|n| n.as_i64().unwrap()).collect()
}

/// `{ ok }` or `{ refused }`, as the tool writes an answer.
fn answer<T>(
    got: Result<T, sts_kdc::kdc::ports::Refusal>,
    ok: impl FnOnce(T) -> Json,
) -> Json {
    match got {
        Ok(v) => json!({ "ok": ok(v) }),
        Err(r) => json!({ "refused": { "code": r.code,
            "errorCode": r.error_code.as_str(), "eText": r.e_text,
            "eData": r.e_data.map(|d| {
                sts_kerberos::primitives::to_hex(&d)
            }) } }),
    }
}
