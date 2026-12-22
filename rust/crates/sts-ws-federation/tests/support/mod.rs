// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the vector tests share: how a vector is read into this crate's
//! values, how a refusal and a page are compared, and the tally.

#![allow(clippy::unwrap_used, dead_code)] // for tests, each using a part

use std::collections::BTreeSet;

use serde_json::{json, Value as Json};
use sts_crypto::xmldsig::XmlPolicy;
use sts_saml::assertion::{AttributeRow, XmlSigner};
use sts_saml::authn_context::SessionFacts;
use sts_saml::saml11::Attribute11;
use sts_ws_federation::page::{self, Post, Words};
use sts_ws_federation::refusal::{Asker, Refusal};
use sts_ws_federation::request::Params;
use sts_ws_federation::response::{CustomAttributes, Person};
use sts_ws_federation::signin::{Issue, Session};

pub fn s(v: &Json) -> &str {
    v.as_str().unwrap_or("")
}

pub fn b(v: &Json) -> bool {
    v.as_bool().unwrap_or(false)
}

pub fn list(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

pub fn strings(v: &Json) -> Vec<String> {
    list(v).iter().map(|x| s(x).to_string()).collect()
}

pub fn pairs(v: &Json) -> Vec<(String, String)> {
    list(v)
        .iter()
        .map(|p| (s(&p[0]).to_string(), s(&p[1]).to_string()))
        .collect()
}

pub fn params_of(v: &Json) -> Params {
    Params::merged(&pairs(v), &[])
}

/// The failures of a set, printed a few at a time.
#[derive(Default)]
pub struct Tally {
    pub cases: usize,
    pub wrong: Vec<String>,
}

impl Tally {
    pub fn same(&mut self, what: &str, ours: &str, node: &str) {
        self.cases += 1;
        if ours == node {
            return;
        }
        let at = ours
            .bytes()
            .zip(node.bytes())
            .position(|(x, y)| x != y)
            .unwrap_or(ours.len().min(node.len()));
        let cut = |t: &str| {
            let from = at.saturating_sub(60);
            String::from_utf8_lossy(
                &t.as_bytes()[from.min(t.len())..(at + 160).min(t.len())],
            )
            .into_owned()
        };
        self.wrong.push(format!(
            "{what} at {at}:\n  node {}\n  rust {}",
            cut(node),
            cut(ours)
        ));
    }

    pub fn json(&mut self, what: &str, ours: &Json, node: &Json) {
        self.same(what, &ours.to_string(), &node.to_string());
    }

    pub fn end(self, set: &str) {
        eprintln!("{set}: {} compared", self.cases);
        assert!(self.cases > 0, "{set}: nothing was compared");
        assert!(
            self.wrong.is_empty(),
            "{set}: {} of {} differ\n{}",
            self.wrong.len(),
            self.cases,
            self.wrong[..self.wrong.len().min(8)].join("\n")
        );
    }
}

/// The vector tool's translator: the key and its values, and a key no
/// catalog has is a failure.
pub struct Keyed(BTreeSet<String>);

impl Keyed {
    pub fn of(keys: &Json) -> Keyed {
        Keyed(strings(keys).into_iter().collect())
    }
}

impl Words for Keyed {
    fn has(&self, key: &str) -> bool {
        self.0.contains(key)
    }

    fn html(&self, key: &str, params: &[(&str, &str)]) -> String {
        assert!(self.has(key), "no such message: {key}");
        if params.is_empty() {
            return format!("[{key}]");
        }
        let said: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}:{}", json!(k), json!(v)))
            .collect();
        format!("[{key} {{{}}}]", said.join(","))
    }

    fn text(&self, key: &str, params: &[(&str, &str)]) -> String {
        self.html(key, params)
    }

    fn html_attributes(&self) -> String {
        " lang=\"en\" dir=\"ltr\"".to_string()
    }
}

pub fn refused(
    t: &mut Tally,
    what: &str,
    r: &Refusal,
    who: &Asker<'_>,
    words: &Keyed,
    node: &Json,
) {
    t.json(
        what,
        &json!({ "code": r.code.as_str(), "status": r.status,
                 "title": r.title, "detail": r.detail }),
        &json!({ "code": node["refused"]["code"],
                 "status": node["refused"]["status"],
                 "title": node["refused"]["title"],
                 "detail": node["refused"]["detail"] }),
    );
    let p = r.page(words, who);
    let rows: Vec<Json> = p
        .diagnostics
        .iter()
        .map(|d| json!({ "label": d.label, "value": d.value }))
        .collect();
    let n = &node["page"];
    t.json(
        &format!("{what}, the page"),
        &json!([
            p.chooser,
            p.status,
            p.title,
            p.message,
            p.after,
            p.background,
            rows
        ]),
        &json!([
            n["chooser"],
            n["status"],
            n["title"],
            n["message"],
            n["after"],
            n["background"],
            n["diagnostics"]
        ]),
    );
}

pub fn issue_of(one: &Json) -> Issue {
    let step_ups = b(&one["stepUps"]);
    Issue {
        realm: s(&one["realm"]).to_string(),
        wreply: s(&one["wreply"]).to_string(),
        token_type: s(&one["tokenType"]).to_string(),
        path: if step_ups {
            "/wsfed/initiate/x"
        } else {
            page::PASSIVE_PATH
        }
        .to_string(),
        step_ups,
        params: params_of(&one["params"]),
    }
}

pub fn policy_of(v: &Json) -> XmlPolicy {
    XmlPolicy {
        sha1_allowed: b(&v["sha1Allowed"]),
        broken_algorithms: b(&v["brokenAlgorithms"]),
        signature_algorithms: strings(&v["signatureAlgorithms"]),
        accepted_signature_algorithms: strings(
            &v["acceptedSignatureAlgorithms"],
        ),
        accepted_digest_algorithms: strings(&v["acceptedDigestAlgorithms"]),
        pqc_only: b(&v["pqcOnly"]),
        jose_signing_algorithms: strings(&v["joseSigningAlgorithms"]),
        jose_accepted_algorithms: strings(&v["joseAcceptedAlgorithms"]),
        omits_unapproved_curves: b(&v["omitsUnapprovedCurves"]),
        min_rsa_bits: v["minRsaBits"].as_u64().unwrap() as u32,
        rsa_exempt_keys: strings(&v["rsaExemptKeys"]),
        rsa_grandfathered: None,
    }
}

pub fn signer_of(v: &Json) -> XmlSigner {
    let one = &v["signer"];
    XmlSigner {
        private_key_pem: s(&one["privateKeyPem"]).to_string(),
        cert_pem: s(&one["certPem"]).to_string(),
        chain_pem: strings(&one["chainPem"]),
        sig_alg: s(&one["sigAlg"]).to_string(),
        c14n_alg: s(&one["c14nAlg"]).to_string(),
        policy: policy_of(&one["policy"]),
    }
}

pub fn person_of(u: &Json) -> Person {
    let text = |key: &str| s(&u[key]).to_string();
    Person {
        sub: text("sub"),
        username: text("username"),
        given_name: text("given_name"),
        family_name: text("family_name"),
        email: text("email"),
    }
}

pub fn nonce_in(page: &str) -> String {
    page.split_once(" nonce=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map_or(String::new(), |(nonce, _)| nonce.to_string())
}

pub fn with_nonce(tag: &str, nonce: &str) -> String {
    tag.replace(&nonce_in(tag), nonce)
}

/// A session of the vectors: `record` and `authTime`.
pub fn session_from(one: &Json) -> Session {
    let r = &one["record"];
    Session {
        id: s(&r["id"]).to_string(),
        username: s(&r["user"]["username"]).to_string(),
        auth_time: one["authTime"].as_f64().unwrap(),
        facts: SessionFacts {
            authenticated: r["authenticated"] != json!(false),
            amr: strings(&r["amr"]),
            acr: s(&r["acr"]).to_string(),
            via: s(&r["via"]).to_string(),
        },
        record: r.clone(),
    }
}

/// The custom attributes, of either profile.
pub fn custom_of(saml2: &Json, saml11: &Json) -> CustomAttributes {
    CustomAttributes {
        saml2: list(saml2)
            .iter()
            .map(|a| AttributeRow {
                name: s(&a["name"]).to_string(),
                name_format: s(&a["nameFormat"]).to_string(),
                values: strings(&a["values"]),
                ..AttributeRow::default()
            })
            .collect(),
        saml11: list(saml11)
            .iter()
            .map(|a| Attribute11 {
                name: s(&a["name"]).to_string(),
                namespace: s(&a["namespace"]).to_string(),
                values: strings(&a["values"]),
            })
            .collect(),
    }
}

/// The page the endpoint draws around a `wresult`, with the nonce of Node's:
/// a nonce is the response's own.
pub fn page_of(
    issue: &Issue,
    wresult: &str,
    hold: bool,
    words: &Keyed,
    node_page: &str,
) -> String {
    let tag = if hold {
        String::new()
    } else {
        let mut scripts = sts_http::scripts::ScriptSet::new();
        let tag = scripts.tag(
            page::AUTOPOST_PATH,
            &sts_http::scripts::integrity_of(page::AUTOPOST_SCRIPT.as_bytes()),
            false,
        );
        with_nonce(&tag, &nonce_in(node_page))
    };
    page::sign_in_response_document(
        &Post {
            wreply: &issue.wreply,
            wresult,
            wctx: issue.params.get("wctx"),
            realm: &issue.realm,
            token_type: &issue.token_type,
            hold: hold.then_some("REMEMBERCANCEL"),
        },
        words,
        &tag,
    )
}
