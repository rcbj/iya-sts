// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! A sign-in through a partner that answers with an assertion, over HTTP:
//! SAML 2.0, SAML 1.1 and WS-Federation. Its helpers are no hot path, and
//! being a test's they carry no span.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_crypto::xmldsig::Placement;
use sts_crypto::xmlenc;
use sts_saml::assertion::XmlSigner;
use sts_xml::dom::Document;

use super::{Answer, Browser, Run, FED, THEIRS};

pub(super) const PEER: &str = "https://idp.partner.example/";
pub(super) const NS: &str = "urn:oasis:names:tc:SAML:2.0";

/// The key a realm signs XML with: a partner's, or somebody else's.
pub(super) async fn signer(run: &Run, of: &str) -> XmlSigner {
    let stack = &run.stack;
    let keys = stack.persistence.key_sets().unwrap();
    keys.open_or_make(of).await.unwrap();
    let one = stack.registry.get(of).unwrap();
    realm::run_sync(one, || stack.saml.signer("saml").unwrap().0)
}

pub(super) async fn started(units: bool, more: Json) -> Run {
    let run = Run::start(units, json!({})).await;
    let theirs = signer(&run, THEIRS).await;
    let mut all = json!({
        "fedProtocol": "saml2", "fedPeer": PEER, "fedClientId": "",
        "fedSigningCertificate":
            sts_federation::secrets::strip_pem(&theirs.cert_pem),
    });
    for (name, value) in more.as_object().unwrap() {
        all[name] = value.clone();
    }
    run.relationship("default", all);
    run
}

pub(super) fn at(seconds: i64) -> String {
    let now = chrono::Utc::now() + chrono::Duration::seconds(seconds);
    sts_core::time::iso(now)
}

fn acs() -> String {
    format!("http://sts.example/federation/acs/{FED}")
}

/// What an assertion says.
#[derive(Clone)]
pub(super) struct Says {
    id: String,
    issuer: String,
    pub(super) subject: String,
    audience: String,
    recipient: String,
    /// The request, or '' to name none.
    to: String,
    until: i64,
    from: i64,
    /// The whole of its Conditions, where they are to be another's.
    conditions: Option<String>,
}

pub(super) fn says(id: &str, to: &str) -> Says {
    Says {
        id: id.into(),
        issuer: PEER.into(),
        subject: "s-1".into(),
        audience: acs(),
        recipient: acs(),
        to: to.into(),
        until: 300,
        from: -60,
        conditions: None,
    }
}

impl Says {
    pub(super) fn assertion(&self) -> String {
        let to = match self.to.as_str() {
            "" => String::new(),
            to => format!(" InResponseTo=\"{to}\""),
        };
        let conditions = self.conditions.clone().unwrap_or_else(|| {
            format!(
                "<saml:Conditions NotBefore=\"{}\" NotOnOrAfter=\"{}\">\
                 <saml:AudienceRestriction><saml:Audience>{}\
                 </saml:Audience></saml:AudienceRestriction>\
                 </saml:Conditions>",
                at(self.from),
                at(self.until),
                self.audience
            )
        });
        format!(
            "<saml:Assertion xmlns:saml=\"{NS}:assertion\" ID=\"{}\" \
             Version=\"2.0\" IssueInstant=\"{}\"><saml:Issuer>{}\
             </saml:Issuer><saml:Subject><saml:NameID>{}</saml:NameID>\
             <saml:SubjectConfirmation Method=\"{NS}:cm:bearer\">\
             <saml:SubjectConfirmationData Recipient=\"{}\" \
             NotOnOrAfter=\"{}\"{to}/></saml:SubjectConfirmation>\
             </saml:Subject>{conditions}<saml:AuthnStatement \
             AuthnInstant=\"{}\" SessionIndex=\"i-1\"/>\
             <saml:AttributeStatement><saml:Attribute Name=\"email\">\
             <saml:AttributeValue>ann@partner.example\
             </saml:AttributeValue></saml:Attribute>\
             </saml:AttributeStatement></saml:Assertion>",
            self.id,
            at(0),
            self.issuer,
            self.subject,
            self.recipient,
            at(self.until),
            at(-5),
        )
    }

    pub(super) fn assertion11(&self) -> String {
        format!(
            "<saml:Assertion \
             xmlns:saml=\"urn:oasis:names:tc:SAML:1.0:assertion\" \
             MajorVersion=\"1\" MinorVersion=\"1\" AssertionID=\"{}\" \
             Issuer=\"{}\" IssueInstant=\"{}\"><saml:Conditions \
             NotBefore=\"{}\" NotOnOrAfter=\"{}\">\
             <saml:AudienceRestrictionCondition><saml:Audience>{}\
             </saml:Audience></saml:AudienceRestrictionCondition>\
             </saml:Conditions><saml:AuthenticationStatement \
             AuthenticationMethod=\"urn:x\" AuthenticationInstant=\"{}\">\
             <saml:Subject><saml:NameIdentifier>{}</saml:NameIdentifier>\
             </saml:Subject></saml:AuthenticationStatement>\
             </saml:Assertion>",
            self.id,
            self.issuer,
            at(0),
            at(self.from),
            at(self.until),
            self.audience,
            at(-5),
            self.subject,
        )
    }
}

pub(super) fn response(inside: &str, to: &str) -> String {
    response_with(inside, to, "Success", &acs())
}

fn response_with(
    inside: &str,
    to: &str,
    status: &str,
    destination: &str,
) -> String {
    format!(
        "<samlp:Response xmlns:samlp=\"{NS}:protocol\" ID=\"_r\" \
         Version=\"2.0\" IssueInstant=\"{}\" InResponseTo=\"{to}\" \
         Destination=\"{destination}\"><saml:Issuer \
         xmlns:saml=\"{NS}:assertion\">{PEER}</saml:Issuer><samlp:Status>\
         <samlp:StatusCode Value=\"{NS}:status:{status}\"/>\
         </samlp:Status>{inside}</samlp:Response>",
        at(0)
    )
}

fn response11(inside: &str) -> String {
    format!(
        "<samlp:Response \
         xmlns:samlp=\"urn:oasis:names:tc:SAML:1.0:protocol\" \
         ResponseID=\"_r\" MajorVersion=\"1\" MinorVersion=\"1\" \
         IssueInstant=\"{}\" Recipient=\"{}\"><samlp:Status>\
         <samlp:StatusCode Value=\"samlp:Success\"/></samlp:Status>\
         {inside}</samlp:Response>",
        at(0),
        acs()
    )
}

pub(super) fn wresult(inside: &str) -> String {
    format!(
        "<t:RequestSecurityTokenResponse \
         xmlns:t=\"http://schemas.xmlsoap.org/ws/2005/02/trust\">\
         <t:RequestedSecurityToken>{inside}</t:RequestedSecurityToken>\
         </t:RequestSecurityTokenResponse>"
    )
}

impl XmlSignerExt for XmlSigner {
    fn signed(&self, xml: &str) -> String {
        self.sign(xml, Placement::First).unwrap()
    }
}

pub(super) trait XmlSignerExt {
    fn signed(&self, xml: &str) -> String;
}

pub(super) async fn post(
    run: &Run,
    browser: &mut Browser,
    fields: &[(&str, &str)],
) -> Answer {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let to = format!("/federation/acs/{FED}");
    browser.send(run, "POST", &to, &form).await
}

pub(super) async fn answer(
    run: &Run,
    browser: &mut Browser,
    xml: &str,
    handle: &str,
) -> Answer {
    let sent = STANDARD.encode(xml);
    let fields = [("SAMLResponse", sent.as_str()), ("RelayState", handle)];
    post(run, browser, &fields).await
}

/// A SAML 2.0 sign-in that was started: its handle and the request's ID.
pub(super) async fn asked(
    run: &Run,
    browser: &mut Browser,
) -> (String, String) {
    let sent = run.begun(browser, "").await;
    let deflated = STANDARD.decode(&sent["SAMLRequest"]).unwrap();
    let mut xml = String::new();
    use std::io::Read as _;
    flate2::read::DeflateDecoder::new(&deflated[..])
        .read_to_string(&mut xml)
        .unwrap();
    let doc = Document::parse(&xml).unwrap();
    let root = doc.document_element().unwrap();
    let root = doc.element(root).unwrap();
    let said = |name: &str| root.attr(name).unwrap().to_string();
    assert_eq!(said("AssertionConsumerServiceURL"), acs());
    (sent["RelayState"].clone(), said("ID"))
}

async fn saml2(units: bool) {
    let run = started(units, json!({})).await;
    let theirs = signer(&run, THEIRS).await;
    let mut browser = Browser::default();

    // Signed as an assertion, and signed as a response.
    for (n, whole) in [false, true].into_iter().enumerate() {
        let (handle, to) = asked(&run, &mut browser).await;
        let one = says(&format!("_a{n}"), &to).assertion();
        let xml = if whole {
            theirs.signed(&response(&one, &to))
        } else {
            response(&theirs.signed(&one), &to)
        };
        let held = browser.clone();
        let done = answer(&run, &mut browser, &xml, &handle).await;
        assert_eq!(done.status, 303, "{}", done.text);
        assert!(done.session().is_some());
        let again = answer(&run, &mut held.clone(), &xml, &handle).await;
        assert_eq!(again.status, 401, "{}", again.text);
        assert!(again.session().is_none());
    }
    let people = run.linked("default");
    assert_eq!(people.len(), 1);
    assert_eq!(people[0].attributes["mail"], ["ann@partner.example"]);
    assert_eq!(run.noted("fedAuthentications"), "2");
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_partner_signs_somebody_in_once() {
    saml2(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_partner_signs_somebody_in_once_in_units() {
    saml2(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_answer_that_does_not_hold_signs_nobody_in() {
    let run = started(false, json!({})).await;
    let theirs = signer(&run, THEIRS).await;
    let somebody = signer(&run, "acme").await;
    type Made = Box<dyn Fn(&Says) -> String>;
    let signed = |change: fn(&mut Says)| -> Made {
        let theirs = theirs.clone();
        Box::new(move |good| {
            let mut one = good.clone();
            change(&mut one);
            response(&theirs.signed(&one.assertion()), &good.to)
        })
    };
    let made = |make: fn(&Says, &XmlSigner, &XmlSigner) -> String| -> Made {
        let (theirs, somebody) = (theirs.clone(), somebody.clone());
        Box::new(move |good| make(good, &theirs, &somebody))
    };
    let cases: Vec<(&str, Made)> = vec![
        (
            "another audience",
            signed(|s| s.audience = "https://x".into()),
        ),
        (
            "another recipient",
            signed(|s| s.recipient = "https://x".into()),
        ),
        ("another issuer", signed(|s| s.issuer = "https://x".into())),
        ("another request", signed(|s| s.to = "_other".into())),
        ("no request", signed(|s| s.to = String::new())),
        ("one that is over", signed(|s| s.until = -3600)),
        ("one that is not yet", signed(|s| s.from = 3600)),
        (
            "no audience",
            signed(|s| s.conditions = Some(String::new())),
        ),
        ("no ID", signed(|s| s.id = String::new())),
        (
            "times that are none",
            signed(|s| {
                s.conditions = Some(format!(
                    "<saml:Conditions NotOnOrAfter=\"later\">\
                     <saml:AudienceRestriction><saml:Audience>{}\
                     </saml:Audience></saml:AudienceRestriction>\
                     </saml:Conditions>",
                    acs()
                ));
            }),
        ),
        ("nobody's", made(|s, _, _| response(&s.assertion(), &s.to))),
        (
            "somebody else's",
            made(|s, _, else_| response(&else_.signed(&s.assertion()), &s.to)),
        ),
        (
            "an altered one",
            made(|s, theirs, _| {
                let one = theirs.signed(&s.assertion());
                response(&one.replace(">s-1<", ">root<"), &s.to)
            }),
        ),
        (
            "a second one before the signed one",
            made(|s, theirs, _| {
                let mut other = s.clone();
                (other.id, other.subject) = ("_x".into(), "root".into());
                let both = other.assertion() + &theirs.signed(&s.assertion());
                response(&both, &s.to)
            }),
        ),
        (
            "the signed one inside another",
            made(|s, theirs, _| {
                let mut other = s.clone();
                other.subject = "root".into();
                let inside = theirs.signed(&s.assertion());
                let end = "</saml:Assertion>";
                let other = other.assertion().replace(
                    end,
                    &format!("<saml:Advice>{inside}</saml:Advice>{end}"),
                );
                response(&other, &s.to)
            }),
        ),
        (
            "one sent elsewhere",
            made(|s, theirs, _| {
                let one = theirs.signed(&s.assertion());
                response_with(&one, &s.to, "Success", "https://x")
            }),
        ),
        (
            "a refusal",
            made(|s, theirs, _| {
                let one = theirs.signed(&s.assertion());
                response_with(&one, &s.to, "Requester", &acs())
            }),
        ),
        ("no assertion", made(|s, _, _| response("", &s.to))),
        ("no XML", made(|_, _, _| "nothing".to_string())),
    ];
    for (n, (what, make)) in cases.iter().enumerate() {
        let mut browser = Browser::default();
        let (handle, to) = asked(&run, &mut browser).await;
        let xml = make(&says(&format!("_c{n}"), &to));
        let no = answer(&run, &mut browser, &xml, &handle).await;
        assert!((400..500).contains(&no.status), "{what}: {}", no.status);
        assert!(no.session().is_none(), "{what}");
    }
    // A good one with no sign-in behind it, and with somebody else's.
    let good = |id: &str, to: &str| {
        response(&theirs.signed(&says(id, to).assertion()), to)
    };
    let mut browser = Browser::default();
    for handle in ["", "fed-unknown"] {
        let xml = good("_u", "_q");
        let no = answer(&run, &mut browser, &xml, handle).await;
        assert_eq!(no.status, 401);
    }
    let (handle, to) = asked(&run, &mut browser).await;
    run.bind_to_another_browser();
    let no = answer(&run, &mut browser, &good("_b", &to), &handle).await;
    assert_eq!(no.status, 401);
    assert!(run.linked("default").is_empty());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsolicited_answer_is_taken_where_allowed_and_once() {
    let run = started(false, json!({ "fedAllowUnsolicited": "TRUE" })).await;
    let theirs = signer(&run, THEIRS).await;
    let xml = response(&theirs.signed(&says("_u", "").assertion()), "");
    let mut browser = Browser::default();
    let done = answer(&run, &mut browser, &xml, "").await;
    assert!(done.session().is_some(), "{} {}", done.status, done.text);
    let again = answer(&run, &mut Browser::default(), &xml, "").await;
    assert_eq!(again.status, 401);
    assert!(again.session().is_none());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_encrypted_assertion_is_opened_and_a_plain_one_can_be_refused() {
    let key = signer(&Run::start(false, json!({})).await, "acme").await;
    let row = json!({
        "v": 1, "kid": "k1", "state": "current", "keyType": "rsa-3072",
        "certificate": key.cert_pem, "privateKey": key.private_key_pem,
    });
    let more = json!({
        "fedEncryptionKey": [row.to_string()],
        "fedAllowUnencrypted": "FALSE",
    });
    let run = started(false, more).await;
    let theirs = signer(&run, THEIRS).await;
    let mut browser = Browser::default();
    let (handle, to) = asked(&run, &mut browser).await;
    let one = theirs.signed(&says("_e", &to).assertion());
    let options = xmlenc::EncryptOptions {
        key_transport: Some("rsa-oaep"),
        ..Default::default()
    };
    let inside =
        xmlenc::encrypt_element(&one, &key.cert_pem, &options).unwrap();
    let xml = response(&inside, &to);
    let done = answer(&run, &mut browser, &xml, &handle).await;
    assert!(done.session().is_some(), "{} {}", done.status, done.text);

    // Two, one of them encrypted.
    let (handle, to) = asked(&run, &mut browser).await;
    let xml = response(&(inside + &one), &to);
    let no = answer(&run, &mut browser, &xml, &handle).await;
    assert_eq!(no.status, 400);
    run.stop().await;
}

async fn answered_by_target(protocol: &str) {
    let run = started(false, json!({ "fedProtocol": protocol })).await;
    let theirs = signer(&run, THEIRS).await;
    let give = |id: &str, subject: &str| {
        let mut one = says(id, "");
        one.subject = subject.to_string();
        let one = theirs.signed(&one.assertion11());
        if protocol == "wsfed" {
            ("wresult", "wctx", wresult(&one))
        } else {
            let xml = STANDARD.encode(response11(&one));
            ("SAMLResponse", "TARGET", xml)
        }
    };
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let (field, handle, xml) = give("_1", "s-1");
    let fields = [(field, xml.as_str()), (handle, sent[handle].as_str())];
    let done = post(&run, &mut browser, &fields).await;
    assert_eq!(done.status, 303, "{protocol}: {}", done.text);
    assert!(done.session().is_some());

    // The same assertion for another sign-in, and one altered.
    let mut other = Browser::default();
    let sent = run.begun(&mut other, "").await;
    let fields = [(field, xml.as_str()), (handle, sent[handle].as_str())];
    let no = post(&run, &mut other, &fields).await;
    assert_eq!(no.status, 401, "{protocol}: {}", no.text);
    assert!(no.session().is_none());

    // One with no sign-in behind it.
    let (field, _, xml) = give("_2", "s-1");
    let no = post(&run, &mut other, &[(field, xml.as_str())]).await;
    assert_eq!(no.status, 401);

    // A sign-in begun in another browser.
    let sent = run.begun(&mut other, "").await;
    run.bind_to_another_browser();
    let fields = [(field, xml.as_str()), (handle, sent[handle].as_str())];
    let no = post(&run, &mut other, &fields).await;
    assert_eq!(no.status, 401);
    assert_eq!(run.linked("default").len(), 1);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saml_1_1_partner_signs_somebody_in_once() {
    answered_by_target("saml11").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ws_federation_partner_signs_somebody_in_once() {
    answered_by_target("wsfed").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_is_posted_is_signed_in_a_form() {
    let more = json!({ "fedBinding": "HTTP-POST", "fedSignRequest": "TRUE" });
    let run = started(false, more).await;
    // The service's own key, which its start makes.
    signer(&run, "default").await;
    let mut browser = Browser::default();
    let to = format!("/federation/login/{FED}");
    let page = browser.ask(&run, "GET", &to).await;
    assert_eq!(page.status, 200, "{}", page.text);
    let sent = page.text.split("name=\"SAMLRequest\" value=\"").nth(1);
    let sent = sent.unwrap().split('"').next().unwrap();
    let xml = String::from_utf8(STANDARD.decode(sent).unwrap()).unwrap();
    assert!(xml.contains("<ds:SignatureValue>"), "{xml}");
    assert!(page.text.contains("name=\"RelayState\" value=\"fed-"));
    run.stop().await;
}
