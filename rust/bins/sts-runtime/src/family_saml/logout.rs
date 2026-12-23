// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SINGLE LOGOUT (saml-profiles-2.0-os section 4.4), as Node has it: the
//! service provider that asks is answered, and the others the session was
//! used at are COUNTED (`PartialLogout`) and not told from here. Who tells
//! them is `/logout`, through [`Saml2Port`], and the page this endpoint
//! draws for a sign-out nobody asked a protocol for.

use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_authn::ports::Response as SessionResponse;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js;
use sts_crypto::xmldsig::serialize_in_scope;
use sts_crypto::xmlenc::{self, DecryptOptions, DecryptionKey};
use sts_http::error_page;
use sts_logout::ports::Saml2Port;
use sts_saml::assertion::{gen_id, iso_at};
use sts_saml::binding as wire;
use sts_saml::model::escape;
use sts_saml::request::parse_xml;
use sts_saml::response;
use sts_saml::signing_failure::SigningFailure;
use sts_xml::dom::{Document, NodeId};

use super::issue::{Message, Note, To};
use super::parties::Signed;
use super::sso::{Envelope, Params};
use super::{
    binding, name_id_format, status, text, Said, Saml, PROTOCOL, SLO_PATH,
    SSO_PATH,
};
use crate::browser_sso::Visit;
use crate::family_oid4vc::now_ms;

/// Who a LogoutRequest names.
#[derive(Default)]
struct Subject {
    name: String,
    format: String,
    session_index: String,
}

/// The first descendant with a local name.
#[tracing::instrument(level = "debug", skip(doc, from))]
pub(crate) fn first_local(
    doc: &Document,
    from: NodeId,
    local: &str,
) -> Option<NodeId> {
    doc.descendants(from)
        .into_iter()
        .find(|id| doc.element(*id).is_some_and(|e| e.local == local))
}

/// Its text, trimmed; '' for none.
#[tracing::instrument(level = "debug", skip(doc, from))]
pub(crate) fn text_local(doc: &Document, from: NodeId, local: &str) -> String {
    first_local(doc, from, local)
        .map(|id| doc.text(id).trim().to_string())
        .unwrap_or_default()
}

/// An attribute's value; '' for none.
// A hot path, a read of one attribute: no span.
pub(crate) fn attribute(doc: &Document, id: NodeId, name: &str) -> String {
    doc.element(id)
        .and_then(|e| e.attr(name))
        .unwrap_or("")
        .to_string()
}

fn username(session: Option<&Json>) -> String {
    session
        .map(|s| text(&s["user"]["username"]))
        .unwrap_or_default()
}

fn providers(session: Option<&Json>) -> Map<String, Json> {
    session
        .and_then(|s| s["saml2ServiceProviders"].as_object().cloned())
        .unwrap_or_default()
}

impl Saml {
    /// `gaveNameId()`: whether this session gave this service provider that
    /// NameID, in that Format where one is said.
    #[tracing::instrument(level = "debug", skip(self, session))]
    pub(crate) fn gave_name_id(
        &self,
        session: &Json,
        sp: &str,
        name: &str,
        format: &str,
    ) -> bool {
        let there = &session["saml2ServiceProviders"][sp];
        if !there.is_object() {
            return false;
        }
        let given = match there.get("nameId") {
            None => username(Some(session)),
            Some(given) => js::string(given),
        };
        if given != name {
            return false;
        }
        if format.is_empty() || format == name_id_format("unspecified") {
            return true;
        }
        let held = match text(&there["nameIdFormat"]) {
            held if held.is_empty() => {
                text(&self.apps().setting_for(sp, "saml2.nameIdFormat"))
            }
            held => held,
        };
        format == held
    }

    // `sessionNamedBy()`: the session a SessionIndex names; an `Err` where
    // it did not give the NameID beside it.
    fn session_named(
        &self,
        sp: &str,
        who: &Subject,
    ) -> Result<Option<Json>, ()> {
        let sessions = &self.deps().sessions;
        let Some(named) = sessions.session_by_id(&who.session_index) else {
            return Ok(None);
        };
        if self.gave_name_id(&named, sp, &who.name, &who.format) {
            Ok(Some(named))
        } else {
            Err(())
        }
    }

    // `sloAccountOf()`: which of a browser's accounts is signed out.
    fn account_named(&self, visit: &Visit, sp: &str, who: &Subject) -> String {
        let sessions = &self.deps().sessions;
        if !sessions.multiple_accounts() {
            return String::new();
        }
        if !who.session_index.is_empty() {
            if let Ok(Some(named)) = self.session_named(sp, who) {
                return text(&named["id"]);
            }
        }
        if who.name.is_empty() {
            return String::new();
        }
        sessions
            .account_sessions_of(&visit.request)
            .iter()
            .find(|one| self.gave_name_id(one, sp, &who.name, &who.format))
            .map(|one| text(&one["id"]))
            .unwrap_or_default()
    }

    // `namedUnderAnotherFormat()`.
    fn another_format(&self, visit: &Visit, sp: &str, who: &Subject) -> bool {
        if who.name.is_empty() {
            return false;
        }
        let sessions = &self.deps().sessions;
        let held = if sessions.multiple_accounts() {
            sessions.account_sessions_of(&visit.request)
        } else {
            self.browser.session(visit).into_iter().collect()
        };
        let gave = |format: &str| {
            held.iter()
                .any(|one| self.gave_name_id(one, sp, &who.name, format))
        };
        gave("") && !gave(&who.format)
    }

    /// `singleLogout()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn single_logout(
        self: &std::sync::Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        if let Some(refused) = self.refused_repeat(visit) {
            return refused;
        }
        let params = Params::of(visit);
        let scoped = self.scoped(segment);
        let place = format!("{SLO_PATH}/{{sp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        if !params.get("SAMLResponse").is_empty() {
            return self.logout_answered(visit, &params, &scoped.entity_id);
        }
        if params.get("SAMLRequest").is_empty() {
            return self.logout_page(visit, params.get("RelayState"));
        }
        self.logout_asked(visit, &params, &scoped.entity_id)
    }

    // A LogoutResponse: looked at, shown, and nothing else.
    fn logout_answered(
        &self,
        visit: &Visit,
        params: &Params,
        scoped: &str,
    ) -> Response {
        let xml = wire::decode_message(params.get("SAMLResponse"));
        let read = parse_xml(&xml, "LogoutResponse").ok();
        let root = read.as_ref().and_then(|doc| {
            let root = doc.document_element()?;
            Some((doc, root, doc.element(root)?.local.clone()))
        });
        let mut checked = None;
        if let Some((doc, root, local)) = root {
            let from = match text_local(doc, root, "Issuer") {
                from if from.is_empty() => scoped.to_string(),
                from => from,
            };
            if local == "LogoutResponse" {
                let c = self.check_signature(
                    visit,
                    &Signed {
                        what: "LogoutResponse",
                        field: "SAMLResponse",
                        xml: &xml,
                        sp: &from,
                    },
                );
                if let Some((code, title, why)) = c.refusal {
                    return self.error(
                        visit,
                        &Said {
                            status: 403,
                            code: Some(code),
                            title: match title {
                                "" => {
                                    "That LogoutResponse's signature is not \
                                     accepted"
                                }
                                title => title,
                            },
                            detail: why,
                            sp: &from,
                            ..Said::default()
                        },
                    );
                }
                checked = Some(c.assessment);
            }
        }
        self.browser.translated(visit, |t| {
            let say = |key: &str, with: &[(&str, &str)]| {
                error_page::html(
                    t,
                    &format!("handoff.saml2.logoutResponse.{key}"),
                    with,
                )
            };
            let signature = checked.as_ref().map(|a| {
                format!(
                    "<p>{}</p>",
                    say(
                        "signature",
                        &[("outcome", a.outcome), ("why", &a.why)]
                    )
                )
            });
            let title =
                error_page::text(t, "handoff.saml2.logoutResponse.title", &[]);
            self.page(
                &title,
                &format!(
                    "<h1>{}</h1><div class=\"ok\">{}</div><p>{}</p>{}\
                     <pre>{}</pre>",
                    say("heading", &[]),
                    say("ok", &[]),
                    say("why", &[]),
                    signature.unwrap_or_default(),
                    escape(&xml)
                ),
                &error_page::html_attributes(t),
            )
        })
    }

    // A LogoutRequest from a service provider.
    fn logout_asked(
        &self,
        visit: &Visit,
        params: &Params,
        scoped: &str,
    ) -> Response {
        let xml = wire::decode_message(params.get("SAMLRequest"));
        let refuse = |status, code, title: &str, detail: String, sp: &str| {
            self.error(
                visit,
                &Said {
                    status,
                    code: Some(code),
                    title,
                    detail,
                    sp,
                    ..Said::default()
                },
            )
        };
        const NOT_ONE: &str = "That is not a LogoutRequest";
        let doc = match parse_xml(&xml, "LogoutRequest") {
            Ok(doc) => doc,
            Err(why) => {
                return refuse(400, codes::STS_SAML_0019, NOT_ONE, why, "");
            }
        };
        let root = doc.document_element().filter(|id| {
            doc.element(*id).is_some_and(|e| e.local == "LogoutRequest")
        });
        let Some(root) = root else {
            return refuse(
                400,
                codes::STS_SAML_0019,
                NOT_ONE,
                format!(
                    "This endpoint reads <samlp:LogoutRequest> \
                     (saml-core-2.0-os section 3.7.1). An \
                     <samlp:AuthnRequest> goes to {SSO_PATH}."
                ),
                "",
            );
        };
        let sp = match text_local(&doc, root, "Issuer") {
            sp if sp.is_empty() => scoped.to_string(),
            sp => sp,
        };
        if !self.deps().mode.issues_to_unregistered_applications()
            && !self.registered_ahead(&sp)
        {
            let named = if sp.is_empty() {
                "The LogoutRequest names no Issuer, so no ".to_string()
            } else {
                format!("The LogoutRequest's Issuer is \"{sp}\", and no ")
            };
            return refuse(
                403,
                codes::STS_SAML_0104,
                "That service provider is not registered",
                format!(
                    "{named}SAML 2.0 service provider is registered under it \
                     in this realm. In product mode only a registered service \
                     provider may end a session here; nothing was ended."
                ),
                &sp,
            );
        }
        let checked = self.check_signature(
            visit,
            &Signed {
                what: "LogoutRequest",
                field: "SAMLRequest",
                xml: &xml,
                sp: &sp,
            },
        );
        if let Some((code, title, why)) = checked.refusal {
            let title = match title {
                "" => "That LogoutRequest's signature is not accepted",
                title => title,
            };
            let why = format!("{why} The session was NOT ended.");
            return refuse(403, code, title, why, &sp);
        }
        let problem = self.envelope_problem(
            visit,
            &Envelope {
                what: "LogoutRequest",
                version: &attribute(&doc, root, "Version"),
                issue_instant: &attribute(&doc, root, "IssueInstant"),
                destination: &attribute(&doc, root, "Destination"),
                signed: checked.assessment.signed,
            },
        );
        if let Some(p) = problem {
            tracing::warn!(
                "saml2: refused a LogoutRequest from \"{sp}\": {}",
                p.why
            );
            let why = format!("{} The session was NOT ended.", p.why);
            return refuse(400, p.code, &p.title, why, &sp);
        }
        let who = match self.logout_subject(&doc, root) {
            Ok(who) => who,
            Err((code, why)) => {
                tracing::warn!(
                    "saml2: a LogoutRequest from {sp} carried an \
                     <saml:EncryptedID> that could not be read — {why}."
                );
                return refuse(
                    400,
                    code,
                    "That EncryptedID could not be decrypted",
                    format!(
                        "This LogoutRequest carries a <saml:EncryptedID> \
                         rather than a <saml:NameID>, and {why}. The session \
                         was NOT ended, because a logout this service cannot \
                         attribute to anybody is one it cannot honestly \
                         report as done. This service's current encryption \
                         certificate is in its metadata, which is regenerated \
                         on every start."
                    ),
                    &sp,
                );
            }
        };
        let id = attribute(&doc, root, "ID");
        self.logged_out(visit, params, &sp, &id, &who)
    }

    // The NameID, decrypted where it came encrypted, and the SessionIndex.
    fn logout_subject(
        &self,
        doc: &Document,
        root: NodeId,
    ) -> Result<Subject, (sts_core::errors::ErrorCode, String)> {
        let session_index = text_local(doc, root, "SessionIndex");
        let of = |doc: &Document, id: NodeId| Subject {
            name: doc.text(id).trim().to_string(),
            format: attribute(doc, id, "Format"),
            session_index: session_index.clone(),
        };
        if let Some(plain) = first_local(doc, root, "NameID") {
            return Ok(of(doc, plain));
        }
        let Some(sealed) = first_local(doc, root, "EncryptedID") else {
            return Ok(Subject {
                session_index,
                ..Subject::default()
            });
        };
        let bad = |why: String| (codes::STS_SAML_0020, why);
        let keys = self.stack.decryption_keys();
        if keys.is_empty() {
            return Err(bad("this realm has no XML key".to_string()));
        }
        let mode = &self.deps().mode;
        let options = DecryptOptions {
            broken_algorithms: mode.uses_broken_algorithms(),
            allows_legacy_hashes: mode.allows_legacy_hashes(),
            composites: self.xml_composites(),
            ..DecryptOptions::default()
        };
        // With the namespaces it stands in, which the message declared above
        // it and the element read by itself would lack.
        let xml = serialize_in_scope(doc, sealed);
        let opened = self
            .wait(self.deps().threads.crypto.run(move || {
                // `decryptOwnElement()`: the first key's answer is the one
                // told where none of them opens it.
                let mut first = None;
                for key in &keys {
                    let opened = xmlenc::decrypt_element(
                        &xml,
                        &DecryptionKey::from_pem(key),
                        &options,
                    );
                    if opened.ok {
                        return opened;
                    }
                    first.get_or_insert(opened);
                }
                first.unwrap_or_default()
            }))
            .map_err(|e| bad(e.to_string()))?;
        if !opened.ok {
            let code = match opened.code {
                Some(code) if code == codes::STS_KEYS_0070 => code,
                _ => codes::STS_SAML_0020,
            };
            return Err((code, opened.why));
        }
        let read = parse_xml(&opened.xml, "NameID").map_err(bad)?;
        let name = read
            .document_element()
            .ok_or_else(|| bad("it holds no element".to_string()))?;
        Ok(of(&read, name))
    }

    // Ends the session the request names, and answers.
    fn logged_out(
        &self,
        visit: &Visit,
        params: &Params,
        sp: &str,
        id: &str,
        who: &Subject,
    ) -> Response {
        let sessions = &self.deps().sessions;
        let account = self.account_named(visit, sp, who);
        let mut refused =
            account.is_empty() && self.another_format(visit, sp, who);
        let mut ended = None;
        if refused {
            tracing::warn!(
                "{}saml2: a LogoutRequest from \"{sp}\" named the NameID \
                 \"{}\" ({}), which a session in this browser was given under \
                 another Format; nothing was ended.",
                tag(codes::STS_SAML_0090),
                who.name,
                who.format
            );
        } else {
            let mut out = SessionResponse::default();
            ended =
                sessions.end_session_for(&visit.request, &mut out, &account);
            visit.keep(out);
        }
        // THE BACK CHANNEL: a request that came from no signed-in browser
        // ends the session it names, if that session gave it the NameID.
        if !refused && ended.is_none() && !who.session_index.is_empty() {
            match self.session_named(sp, who) {
                Ok(Some(named)) => {
                    ended = sessions.end_session_by_id(
                        &text(&named["id"]),
                        &format!("a SAML 2.0 Single Logout request from {sp}"),
                        "user",
                    );
                }
                Ok(None) => {}
                Err(()) => {
                    refused = true;
                    tracing::warn!(
                        "{}saml2: a LogoutRequest from \"{sp}\" named session \
                         {} and the NameID \"{}\", which is not the NameID \
                         that session was issued there; nothing was ended.",
                        tag(codes::STS_SAML_0090),
                        who.session_index,
                        who.name
                    );
                }
            }
        }
        let others = providers(ended.as_ref())
            .keys()
            .filter(|name| *name != sp)
            .count();
        self.record(json!({
            "identifier": sp,
            "kind": "saml2-service-provider",
            "protocol": PROTOCOL,
            "counts": false,
            "note": "sent a LogoutRequest",
            "fields": { "samlEntityId": sp },
        }));
        let arrived = binding(if visit.method != "POST" {
            "redirect"
        } else if params.get("Signature").is_empty() {
            "post"
        } else {
            "simpleSign"
        });
        let back = self.logout_address(sp, Some(arrived));
        let mark = |out| match refused {
            true => sts_http::mark(out, codes::STS_SAML_0090),
            false => out,
        };
        if back.url.is_empty() {
            return mark(self.nowhere_to_answer(visit, sp, ended.as_ref()));
        }
        let to = To {
            sp: sp.to_string(),
            idp: self.entity_id(visit),
            acs: back.url,
            binding: if back.binding.is_empty() {
                arrived.to_string()
            } else {
                back.binding
            },
            relay_state: params.get("RelayState").to_string(),
            in_response_to: id.to_string(),
        };
        let (code, sub) = if refused {
            ("Requester", "UnknownPrincipal")
        } else if others > 0 {
            ("Success", "PartialLogout")
        } else {
            ("Success", "")
        };
        let message = if others > 0 {
            format!(
                "The browser session ended. {others} other service \
                 provider(s) were signed in on it and were NOT sent a \
                 LogoutRequest from here — see {}{SLO_PATH}.",
                visit.base
            )
        } else {
            String::new()
        };
        let made =
            self.logout_response(&to, code, sub, message)
                .and_then(|xml| {
                    self.deliver(
                        visit,
                        Message {
                            to: &to,
                            field: "SAMLResponse",
                            xml,
                            note: Note::Key(
                                "signedOut",
                                &[
                                    ("element", "<samlp:LogoutResponse>"),
                                    ("from", &back.from),
                                ],
                            ),
                        },
                    )
                });
        mark(made.unwrap_or_else(|failure| {
            self.unsigned(visit, &failure, self.said_of(&to))
        }))
    }

    fn logout_response(
        &self,
        to: &To,
        code: &str,
        sub: &str,
        message: String,
    ) -> Result<String, SigningFailure> {
        const WHAT: &str = "SAML 2.0 LogoutResponse";
        let key = self.response_key(&to.sp, WHAT)?;
        let to = to.clone();
        let code = status(code);
        let sub = if sub.is_empty() { "" } else { status(sub) };
        self.sign(codes::STS_SAML_0013, WHAT, move || {
            response::logout_response(
                &gen_id(),
                &iso_at(now_ms(), 0.0),
                &to.idp,
                &to.acs,
                &to.in_response_to,
                code,
                &message,
                sub,
                key.as_ref(),
            )
        })
    }

    // The session ended, and nobody said where the answer goes.
    fn nowhere_to_answer(
        &self,
        visit: &Visit,
        sp: &str,
        ended: Option<&Json>,
    ) -> Response {
        self.browser.translated(visit, |t| {
            let say = |key: &str, with: &[(&str, &str)]| {
                error_page::html(t, &format!("handoff.{key}"), with)
            };
            let title =
                error_page::text(t, "handoff.saml2.signedOut.title", &[]);
            let inner = format!(
                "<h1>{}</h1><div class=\"ok\">{}</div><p>{}</p><p>{} <a \
                 href=\"/admin/saml2\">{}</a>{}</p>",
                say("common.signedOut", &[]),
                match ended {
                    Some(_) => say(
                        "saml2.sessionEnded",
                        &[("username", &username(ended))]
                    ),
                    None => say("common.noSession", &[]),
                },
                say(
                    "saml2.slo.nowhere",
                    &[("element", "<samlp:LogoutResponse>"), ("sp", sp)]
                ),
                say("saml2.slo.fixBefore", &[]),
                say("saml2.slo.fixLink", &[]),
                say("saml2.slo.fixAfter", &[]),
            );
            self.page(&title, &inner, &error_page::html_attributes(t))
        })
    }

    // `identityProviderInitiatedLogout()`: the session ends, and the page
    // has a link to each service provider's own sign-out.
    fn logout_page(&self, visit: &Visit, relay_state: &str) -> Response {
        let mut out = SessionResponse::default();
        let ended = self.deps().sessions.end_session(&visit.request, &mut out);
        visit.keep(out);
        let targets = self.targets(ended.as_ref());
        self.browser.translated(visit, |t| {
            let say = |key: &str, with: &[(&str, &str)]| {
                error_page::html(t, &format!("handoff.{key}"), with)
            };
            let rows: String = targets
                .iter()
                .map(|one| {
                    let url = text(&one["url"]);
                    let cell = if !url.is_empty() {
                        format!(
                            "<a href=\"{}\">{}</a><br><span class=\"sub\">{}\
                             </span>",
                            escape(&url),
                            say("saml2.idpLogout.send", &[]),
                            escape(&text(&one["from"]))
                        )
                    } else {
                        let why = if one.get("notSigned").is_some() {
                            "saml2.idpLogout.notSigned"
                        } else {
                            "saml2.idpLogout.nowhere"
                        };
                        format!("<span class=\"fail\">{}</span>", say(why, &[]))
                    };
                    format!(
                        "<tr><td><code>{}</code></td><td>{cell}</td></tr>",
                        escape(&text(&one["entityId"]))
                    )
                })
                .collect();
            let count = targets.len().to_string();
            let told = if targets.is_empty() {
                format!("<p>{}</p>", say("saml2.idpLogout.none", &[]))
            } else {
                format!(
                    "<h2>{}</h2><table><thead><tr><th>{}</th><th>\
                     LogoutRequest</th></tr></thead><tbody>{rows}</tbody>\
                     </table><p class=\"sub\">{}</p>",
                    say("saml2.idpLogout.count", &[("n", &count)]),
                    say("saml2.idpLogout.spHeader", &[]),
                    say("saml2.idpLogout.linksNote", &[]),
                )
            };
            let relay = if relay_state.is_empty() {
                String::new()
            } else {
                format!(
                    "<div class=\"meta\"><div>{}</div></div>",
                    say("common.relayState", &[("relayState", relay_state)])
                )
            };
            let inner = format!(
                "<h1>{}</h1><p class=\"sub\">{}</p><div class=\"ok\">{}</div>\
                 {told}{relay}",
                say("common.signedOut", &[]),
                say("saml2.idpLogout.sub", &[]),
                match &ended {
                    Some(_) => say(
                        "saml2.sessionEnded",
                        &[("username", &username(ended.as_ref()))]
                    ),
                    None => say("common.noSession", &[]),
                },
            );
            let title =
                error_page::text(t, "handoff.saml2.signedOut.title", &[]);
            self.page(&title, &inner, &error_page::html_attributes(t))
        })
    }

    // `buildLogoutRequest()`, as the URL it is sent by.
    fn logout_url(
        &self,
        sp: &str,
        given: &Json,
        session: &Json,
        destination: &str,
    ) -> Result<String, SigningFailure> {
        const WHAT: &str = "SAML 2.0 LogoutRequest";
        let name = match given.get("nameId") {
            None => username(Some(session)),
            Some(name) => js::string(name),
        };
        let format = match text(&given["nameIdFormat"]) {
            format if format.is_empty() => {
                text(&self.apps().setting_for(sp, "saml2.nameIdFormat"))
            }
            format => format,
        };
        let plain = response::logout_name_id(&name, &format);
        let subject = if self.on(sp, "saml2.encryptLogoutNameId") {
            // Encrypted by itself, it declares its own namespace.
            let alone = plain.replacen(
                "<saml:NameID",
                &format!(
                    "<saml:NameID xmlns:saml=\"{}\"",
                    sts_saml::model::ns::saml()
                ),
                1,
            );
            self.encrypt_for(sp, alone, "saml:EncryptedID", "logout NameID")
                .xml
        } else {
            plain
        };
        let key = self.response_key(sp, WHAT)?;
        let issuer = text(&given["idpEntityId"]);
        let sid = text(&session["id"]);
        let to = destination.to_string();
        let request = self.sign(codes::STS_SAML_0013, WHAT, move || {
            response::logout_request(
                &gen_id(),
                &iso_at(now_ms(), 0.0),
                &issuer,
                &to,
                &subject,
                &sid,
                key.as_ref(),
            )
        })?;
        self.redirect_url(sp, destination, "SAMLRequest", request, "")
    }

    // `logoutTargetsFor()`.
    fn targets(&self, session: Option<&Json>) -> Vec<Json> {
        let Some(session) = session else {
            return Vec::new();
        };
        providers(Some(session))
            .iter()
            .map(|(sp, given)| {
                let back = self.logout_address(sp, None);
                let mut row = json!({
                    "entityId": sp, "from": back.from,
                    "destination": back.url, "url": "",
                });
                if back.url.is_empty() {
                    return row;
                }
                match self.logout_url(sp, given, session, &back.url) {
                    Ok(url) => row["url"] = json!(url),
                    // It is not told, and the page says so.
                    Err(e) => row["notSigned"] = json!(e.code.as_str()),
                }
                row
            })
            .collect()
    }
}

impl Saml2Port for Saml {
    // Asked by another endpoint, which did not bring this copy of the
    // register up to date: each does so first.
    fn logout_addresses_for(&self, session: &Json) -> Vec<Json> {
        self.shared.door.refresh();
        providers(Some(session))
            .keys()
            .map(|sp| {
                let back = self.logout_address(sp, None);
                json!({ "entityId": sp, "from": back.from,
                        "destination": back.url })
            })
            .collect()
    }

    fn logout_targets_for(&self, session: &Json) -> Vec<Json> {
        self.shared.door.refresh();
        self.targets(Some(session))
    }
}
