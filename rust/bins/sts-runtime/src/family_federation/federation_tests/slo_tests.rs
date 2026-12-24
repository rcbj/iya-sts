// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! A sign-out that a browser carries, from a partner and to one, over HTTP.

use std::collections::HashMap;
use std::io::Read as _;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_crypto::xmldsig::Placement;
use sts_logout::ports::FederationSloPort as _;
use sts_saml::assertion::XmlSigner;
use sts_xml::dom::Document;

use super::saml_tests::{
    answer, asked, at, post, response, says, signer, started, wresult,
    XmlSignerExt as _, NS, PEER,
};
use super::{Answer, Browser, Run, FED, THEIRS};

const THERE: &str = "https://idp.partner.example/slo";

fn here() -> String {
    format!("http://sts.example/federation/slo/{FED}")
}

impl Run {
    fn signed_in(&self) -> Vec<Json> {
        let store = self.stack.signin.sessions.store().in_realm("default");
        let all = store.pick(|_, row| !row["user"].is_null());
        all.into_iter().map(|(_, row)| row).collect()
    }

    /// What `/logout` is told of a session's partner.
    fn told(&self, session: &Json) -> Json {
        let one = self.stack.registry.get("default").unwrap();
        let port = &self.stack.logout_federation;
        realm::run_sync(one, || {
            port.partner_logout_for(session, "http://sts.example")
        })
    }
}

/// A `<LogoutRequest>` of the partner's.
#[derive(Clone)]
struct Asks {
    id: String,
    issuer: String,
    to: String,
    issued: i64,
    until: String,
    name: String,
    index: String,
}

fn asks(id: &str) -> Asks {
    Asks {
        id: id.into(),
        issuer: PEER.into(),
        to: here(),
        issued: 0,
        until: at(300),
        name: "s-1".into(),
        index: "i-1".into(),
    }
}

impl Asks {
    fn xml(&self) -> String {
        let index = match self.index.as_str() {
            "" => String::new(),
            i => format!("<samlp:SessionIndex>{i}</samlp:SessionIndex>"),
        };
        format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{NS}:protocol\" \
             xmlns:saml=\"{NS}:assertion\" ID=\"{}\" Version=\"2.0\" \
             IssueInstant=\"{}\" NotOnOrAfter=\"{}\" Destination=\"{}\">\
             <saml:Issuer>{}</saml:Issuer><saml:NameID>{}</saml:NameID>\
             {index}</samlp:LogoutRequest>",
            self.id,
            at(self.issued),
            self.until,
            self.to,
            self.issuer,
            self.name,
        )
    }
    fn by(&self, signer: &XmlSigner) -> String {
        let to = format!("#{}", self.id);
        signer
            .sign_referenced(&self.xml(), Placement::AfterIssuer, &to)
            .unwrap()
    }
}

async fn sends(run: &Run, browser: &mut Browser, xml: &str) -> Answer {
    let sent = STANDARD.encode(xml);
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("SAMLRequest", sent.as_str()), ("RelayState", "r")])
        .finish();
    let to = format!("/federation/slo/{FED}");
    browser.send(run, "POST", &to, &form).await
}

/// The document in a Redirect binding's address, and its other parameters.
fn redirected(url: &str, field: &str) -> (String, HashMap<String, String>) {
    let url = url::Url::parse(url).unwrap();
    let all: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let deflated = STANDARD.decode(&all[field]).unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(&deflated[..])
        .read_to_string(&mut xml)
        .unwrap();
    (xml, all)
}

async fn comes(run: &Run, theirs: &XmlSigner, id: &str) -> Browser {
    let mut browser = Browser::default();
    let (handle, to) = asked(run, &mut browser).await;
    let one = theirs.signed(&says(id, &to).assertion());
    let xml = response(&one, &to);
    let done = answer(run, &mut browser, &xml, &handle).await;
    assert_eq!(done.status, 303, "{}", done.text);
    browser
}

async fn saml_signs_out(units: bool) {
    let run = started(units, json!({ "fedSloUrl": THERE })).await;
    signer(&run, "default").await;
    let theirs = signer(&run, THEIRS).await;
    let somebody = signer(&run, "acme").await;
    let browser = comes(&run, &theirs, "_a1").await;
    assert_eq!(run.signed_in().len(), 1);

    type Change = fn(&mut Asks);
    let refused: [(&str, Change); 8] = [
        ("another issuer", |a| a.issuer = "https://x.example".into()),
        ("no issuer", |a| a.issuer = String::new()),
        ("another place", |a| a.to = "https://x.example".into()),
        ("no place", |a| a.to = String::new()),
        ("an old one", |a| a.issued = -90_000),
        ("one of tomorrow", |a| a.issued = 90_000),
        ("one that is over", |a| a.until = at(-3600)),
        ("one that ends at no time", |a| a.until = "later".into()),
    ];
    for (n, (what, change)) in refused.into_iter().enumerate() {
        let mut one = asks(&format!("_n{n}"));
        change(&mut one);
        let no = sends(&run, &mut browser.clone(), &one.by(&theirs)).await;
        assert_eq!(no.status, 403, "{what}: {}", no.text);
        assert_eq!(run.signed_in().len(), 1, "{what}");
    }
    let good = asks("_g").by(&theirs);
    for (what, xml, status) in [
        ("nobody's", asks("_g").xml(), 403),
        ("somebody else's", asks("_g").by(&somebody), 403),
        ("an altered one", good.replace(">s-1<", ">s-2<"), 403),
        ("no XML", "nothing".to_string(), 400),
    ] {
        let no = sends(&run, &mut browser.clone(), &xml).await;
        assert_eq!(no.status, status, "{what}: {}", no.text);
        assert_eq!(run.signed_in().len(), 1, "{what}");
    }
    // One that verifies and names nobody here is answered so.
    let mut other = asks("_o");
    other.index = "i-2".into();
    let no = sends(&run, &mut browser.clone(), &other.by(&theirs)).await;
    assert_eq!(no.status, 303, "{}", no.text);
    let (xml, _) = redirected(no.location(), "SAMLResponse");
    assert!(xml.contains("status:UnknownPrincipal"), "{xml}");
    assert_eq!(run.signed_in().len(), 1);

    // Two of the same at once: one of them signs out.
    let (mut one, mut two) = (browser.clone(), browser.clone());
    let (one, two) = tokio::join!(
        sends(&run, &mut one, &good),
        sends(&run, &mut two, &good)
    );
    let both = (one.status.min(two.status), one.status.max(two.status));
    assert_eq!(both, (303, 403), "{} {}", one.text, two.text);
    assert!(run.signed_in().is_empty());
    let done = if one.status == 303 { one } else { two };
    assert!(done.location().starts_with(THERE), "{}", done.location());
    let (xml, all) = redirected(done.location(), "SAMLResponse");
    let doc = Document::parse(&xml).unwrap();
    let root = doc.element(doc.document_element().unwrap()).unwrap();
    assert_eq!(root.attr("InResponseTo"), Some("_g"));
    assert_eq!(root.attr("Destination"), Some(THERE));
    assert!(xml.contains("status:Success"), "{xml}");
    assert!(!xml.contains("PartialLogout"), "{xml}");
    assert_eq!(all["RelayState"], "r");
    assert!(!all["Signature"].is_empty() && !all["SigAlg"].is_empty());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_partner_signs_somebody_out_once() {
    saml_signs_out(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_partner_signs_somebody_out_once_in_units() {
    saml_signs_out(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_partner_is_told_and_its_answer_is_taken_once() {
    let run = started(false, json!({})).await;
    signer(&run, "default").await;
    let theirs = signer(&run, THEIRS).await;
    comes(&run, &theirs, "_a1").await;
    let session = run.signed_in().remove(0);
    // A partner that has no address for it cannot be told.
    let no = run.told(&session);
    assert_eq!(no["ok"], false, "{no}");
    assert!(no["why"].as_str().unwrap().contains("fedSloUrl"), "{no}");

    let mut all = json!({
        "fedProtocol": "saml2", "fedPeer": PEER, "fedClientId": "",
        "fedSloUrl": THERE, "fedSigningCertificate":
            sts_federation::secrets::strip_pem(&theirs.cert_pem),
    });
    run.relationship("default", all.clone());
    let told = run.told(&session);
    assert_eq!(told["ok"], true, "{told}");
    let url = told["target"]["url"].as_str().unwrap();
    let (xml, sent) = redirected(url, "SAMLRequest");
    let doc = Document::parse(&xml).unwrap();
    let root = doc.element(doc.document_element().unwrap()).unwrap();
    let id = root.attr("ID").unwrap().to_string();
    assert!(xml.contains(">s-1</saml:NameID>"), "{xml}");
    assert!(xml.contains(">i-1</samlp:SessionIndex>"), "{xml}");

    let says = |to: &str, status: &str| {
        let xml = format!(
            "<samlp:LogoutResponse xmlns:samlp=\"{NS}:protocol\" \
             xmlns:saml=\"{NS}:assertion\" ID=\"_r\" Version=\"2.0\" \
             IssueInstant=\"{}\" Destination=\"{}\" InResponseTo=\"{to}\">\
             <saml:Issuer>{PEER}</saml:Issuer><samlp:Status>\
             <samlp:StatusCode Value=\"{NS}:status:{status}\"/>\
             </samlp:Status></samlp:LogoutResponse>",
            at(0),
            here()
        );
        theirs
            .sign_referenced(&xml, Placement::AfterIssuer, "#_r")
            .unwrap()
    };
    let to = format!("/federation/slo/{FED}");
    let back = async |xml: &str, relay: &str| {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("SAMLResponse", STANDARD.encode(xml).as_str()),
                ("RelayState", relay),
            ])
            .finish();
        Browser::default().send(&run, "POST", &to, &form).await
    };
    let relay = sent["RelayState"].as_str();
    assert_eq!(back(&says(&id, "Success"), "fed-x").await.status, 400);
    let yes = back(&says(&id, "Success"), relay).await;
    assert_eq!(yes.status, 200, "{}", yes.text);
    assert!(yes.text.contains("confirmed that you are"), "{}", yes.text);
    assert_eq!(back(&says(&id, "Success"), relay).await.status, 400);

    // One that answers another request.
    let relay = |told: &Json| {
        let url = told["target"]["url"].as_str().unwrap();
        redirected(url, "SAMLRequest").1["RelayState"].clone()
    };
    let told = run.told(&session);
    let no = back(&says("_other", "Success"), &relay(&told)).await;
    assert_eq!(no.status, 400);

    // As a form, where the relationship says so.
    all["fedSloBinding"] = json!("HTTP-POST");
    run.relationship("default", all);
    let told = run.told(&session);
    assert_eq!(told["target"]["kind"], "form", "{told}");
    let sent = told["target"]["fields"]["SAMLRequest"].as_str().unwrap();
    let xml = String::from_utf8(STANDARD.decode(sent).unwrap()).unwrap();
    assert!(xml.contains("<ds:SignatureValue>"), "{xml}");
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ws_federation_sign_out_is_confirmed_by_the_person() {
    let run = started(false, json!({ "fedProtocol": "wsfed" })).await;
    let theirs = signer(&run, THEIRS).await;
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let one = theirs.signed(&says("_w", "").assertion11());
    let fields = [
        ("wresult", wresult(&one)),
        ("wctx", sent["wctx"].to_string()),
    ];
    let fields = [
        (fields[0].0, fields[0].1.as_str()),
        (fields[1].0, fields[1].1.as_str()),
    ];
    let done = post(&run, &mut browser, &fields).await;
    assert_eq!(done.status, 303, "{}", done.text);

    let to = format!("/federation/slo/{FED}");
    let ask = format!("{to}?wa=wsignoutcleanup1.0");
    // A browser that holds no session of the partner's.
    let none = Browser::default().ask(&run, "GET", &ask).await;
    assert_eq!(none.status, 200, "{}", none.text);
    assert!(!none.text.contains("name=\"confirm\""));
    let handle = async |browser: &mut Browser| {
        let page = browser.ask(&run, "GET", &ask).await;
        assert_eq!(page.status, 200, "{}", page.text);
        let at = page.text.split("name=\"confirm\" value=\"").nth(1);
        at.unwrap().split('"').next().unwrap().to_string()
    };
    let confirms = async |browser: &mut Browser, handle: &str| {
        let form = format!("wa=wsignoutcleanup1.0&confirm={handle}");
        browser.send(&run, "POST", &to, &form).await
    };
    assert_eq!(confirms(&mut browser, "").await.status, 403);
    assert_eq!(confirms(&mut browser, "fed-x").await.status, 403);
    // One drawn for this browser, in another, is spent and signs nobody out.
    let one = handle(&mut browser).await;
    let no = confirms(&mut Browser::default(), &one).await;
    assert_eq!(no.status, 403, "{}", no.text);
    assert_eq!(confirms(&mut browser, &one).await.status, 403);
    assert_eq!(run.signed_in().len(), 1);
    let one = handle(&mut browser).await;
    let done = confirms(&mut browser, &one).await;
    assert_eq!(done.status, 200, "{}", done.text);
    assert!(run.signed_in().is_empty());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_openid_partner_signs_out_in_its_frame_and_is_told() {
    let run = Run::start(false, json!({})).await;
    let mut browser = Browser::default();
    let who = json!({ "sid": "their-1" });
    let done = run.signs_in(&mut browser, who).await;
    assert_eq!(done.status, 303, "{}", done.text);

    let session = run.signed_in().remove(0);
    let there = format!("{}/end", run.peer);
    run.relationship("default", json!({ "fedEndSessionUrl": there }));
    let told = run.told(&session);
    assert_eq!(told["ok"], true, "{told}");
    let url = told["target"]["url"].as_str().unwrap().to_string();
    let sent: HashMap<_, _> = url::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(sent["post_logout_redirect_uri"], here());
    let back = |state: &str| format!("/federation/slo/{FED}?state={state}");
    let mut anybody = Browser::default();
    for (state, status) in
        [("x", 400), (&sent["state"], 200), (&sent["state"], 400)]
    {
        let went = anybody.ask(&run, "GET", &back(state)).await;
        assert_eq!(went.status, status, "{}", went.text);
    }

    let at = format!("/federation/frontchannel-logout/{FED}");
    let of = |iss: &str, sid: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("iss", iss), ("sid", sid)])
            .finish();
        format!("{at}?{query}")
    };
    for (to, status) in [
        (at.clone(), 400),
        (of("https://x.example", "their-1"), 400),
        (of(&run.peer, "their-2"), 200),
    ] {
        let no = anybody.ask(&run, "GET", &to).await;
        assert_eq!(no.status, status, "{}", no.text);
        assert_eq!(run.signed_in().len(), 1, "{to}");
    }
    let done = anybody.ask(&run, "GET", &of(&run.peer, "their-1")).await;
    assert_eq!(done.status, 200, "{}", done.text);
    assert!(run.signed_in().is_empty());
    let head = done.head.to_lowercase();
    let framed = format!("frame-ancestors {}", run.peer);
    assert!(head.contains(&framed), "{head}");
    assert!(!head.contains("x-frame-options"), "{head}");
    run.stop().await;
}
