// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REFUSAL AT THE PASSIVE ENDPOINT, AND THE PAGE THAT SAYS SO
//! (`wsfedError()`): the profile has no error response to send a relying
//! party, so every refusal is a page of this service's own.
//!
//! [`Refusal`] is the decision: the code the endpoint marks on its response
//! (an operator's name, never drawn), the status, and the technical detail
//! the diagnostics box shows. [`Refusal::page`] is its translated drawing.

use sts_core::errors::{codes, ErrorCode};
use sts_http::error_page::{DiagnosticRow, ErrorPageSpec};
use sts_saml::signing_failure::SigningFailure;

use crate::page::{Words, PASSIVE_PATH};
use crate::request::{accepted_wauth, Action, Params, STEP_UP_MARKER};
use sts_ws_trust::model::{self, escape};

/// What a refusal draws below its sentence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum After {
    #[default]
    Nothing,
    /// The `wa` values this endpoint understands.
    Understands,
    /// The `wauth` values it accepts.
    Accepts,
    /// Asking again, or going on without the `wauth`: which message says
    /// how to ask again.
    Forward(Retry),
    /// The note under a policy's refusal.
    Policy,
}

/// How a person meets a `wauth` they did not meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    HardwarePasskey,
    Passkey,
    Key,
    SecondFactor,
}

/// One refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub status: u16,
    /// The summary in the diagnostics box.
    pub title: &'static str,
    /// The detail there.
    pub detail: String,
    pub after: After,
}

/// Who asked, for the page.
#[derive(Clone, Copy, Debug)]
pub struct Asker<'a> {
    pub params: &'a Params,
    /// `/wsfed/initiate/{rp}`'s segment, or ''.
    pub segment: &'a str,
    /// The person signed in, or ''.
    pub username: &'a str,
    /// The language chooser that returns to this request.
    pub chooser: &'a str,
    /// The one that returns to the realm's front door.
    pub plain_chooser: &'a str,
}

impl Refusal {
    /// A refusal with nothing below its sentence.
    #[tracing::instrument(level = "debug", skip(detail))]
    pub fn new(
        code: ErrorCode,
        status: u16,
        title: &'static str,
        detail: String,
    ) -> Refusal {
        Refusal {
            code,
            status,
            title,
            detail,
            after: After::Nothing,
        }
    }

    /// The same, with something below it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn with(mut self, after: After) -> Refusal {
        self.after = after;
        self
    }

    /// `refusedRepeat()`: a parameter given twice, named by the caller's
    /// `ProtocolRepeats.refusedOf()`.
    #[tracing::instrument(level = "debug")]
    pub fn repeated(name: &str) -> Refusal {
        Refusal::new(
            codes::STS_CORE_0173,
            400,
            "A parameter was given more than once",
            format!(
                "The request gives \"{name}\" more than once, in the query \
                 string, in the body, or in both. WS-Federation defines one \
                 value of each parameter."
            ),
        )
    }

    /// The answer to a `wa` this endpoint does not serve: `wattr1.0` and
    /// `wpseudo1.0` by name (501), anything else as unknown. `None` for one
    /// it does.
    #[tracing::instrument(level = "debug")]
    pub fn of_action(action: Action, wa: &str) -> Option<Refusal> {
        let detail = match action {
            Action::Attribute => {
                "wattr1.0 is the attribute service (section 3.2/13.3): a \
                 relying party asking the identity provider for more claims \
                 about a subject it already has a token for. It is not \
                 implemented here, and it is named rather than silently \
                 rejected because \"unknown wa\" would send someone looking \
                 for a typo. Every claim this service has about a subject is \
                 already in the token: the name identifier, name, given \
                 name, surname, mail address, UPN, and how and when they \
                 authenticated."
            }
            Action::Pseudonym => {
                "wpseudo1.0 is the pseudonym service (section 3.3/13.4), \
                 which issues a per-relying-party pseudonym for a subject. It \
                 is not implemented here. There would be nothing behind it: \
                 this service holds no per-relying-party state to map a \
                 pseudonym to."
            }
            Action::Unknown => {
                return Some(
                    Refusal::new(
                        codes::STS_WSFED_0013,
                        400,
                        "Unknown wa",
                        format!(
                            "This endpoint does not understand wa=\"{wa}\"."
                        ),
                    )
                    .with(After::Understands),
                );
            }
            _ => return None,
        };
        Some(Refusal::new(
            codes::STS_WSFED_0012,
            501,
            "That service is not implemented",
            detail.to_string(),
        ))
    }

    /// `refuseUnencrypted()`: a registered encryption certificate the token
    /// is not encrypted to, under STS-WSFED-0033 or 0034.
    #[tracing::instrument(level = "debug")]
    pub fn unencrypted(code: ErrorCode, realm: &str) -> Refusal {
        Refusal::new(
            code,
            500,
            "The token cannot be encrypted",
            format!(
                "Relying party \"{realm}\" registered an encryption \
                 certificate, and the token cannot be encrypted to it. \
                 Correct samlEncryptionCertificate on its application entry."
            ),
        )
    }

    /// `tokenNotSigned()`: a token that could not be signed is not sent,
    /// signed or otherwise, and the page answers under the signer's code.
    #[tracing::instrument(level = "debug", skip(failure))]
    pub fn not_signed(realm: &str, failure: &SigningFailure) -> Refusal {
        Refusal::new(
            failure.code,
            500,
            "The token could not be signed",
            format!(
                "This identity provider could not sign the {} for relying \
                 party \"{realm}\", so it sent nothing to it. Why is in the \
                 log, under the code the failure was recorded with.",
                failure.what
            ),
        )
    }

    /// `wsfedError()`: the page, for `ErrorPage.send()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn page(&self, t: &dyn Words, who: &Asker<'_>) -> ErrorPageSpec {
        let code = self.code;
        let p = who.params;
        // AN IDENTITY-PROVIDER-INITIATED LINK THAT NAMED A `wreply` IS NOT
        // ECHOED: the address is what was refused, and neither the
        // diagnostics nor the language chooser's return path carries it.
        let echoes = code != codes::STS_WSFED_0026;
        let realm = match p.get("wtrealm") {
            "" => who.segment,
            named => named,
        };
        let heading = if code == codes::STS_WSFED_0007 {
            "wsfedErrors.title.cancelled"
        } else if code == codes::STS_WSFED_0012 || code == codes::STS_WSFED_0013
        {
            "wsfedErrors.title.request"
        } else {
            "wsfedErrors.title.signIn"
        };
        let own = format!("wsfedErrors.refusal.{}", code.as_str());
        let sentence = [own.as_str(), "wsfedErrors.refusal.general"]
            .into_iter()
            .find(|key| t.has(key))
            .map(|key| t.html(key, &[("realm", realm), ("wa", p.get("wa"))]))
            .unwrap_or_default();
        let row = |key: &str, value: &str| DiagnosticRow {
            label: t.text(&format!("errorPages.{key}"), &[]),
            value: value.to_string(),
        };
        ErrorPageSpec {
            chooser: if echoes {
                who.chooser
            } else {
                who.plain_chooser
            }
            .to_string(),
            status: self.status,
            title: t.text(heading, &[]),
            message: sentence,
            after: self.below(t, p),
            background: t.html("wsfedErrors.background", &[]),
            diagnostics: vec![
                row("wa", p.get("wa")),
                row("wtrealm", realm),
                row("wreply", if echoes { p.get("wreply") } else { "" }),
                row("wctx", p.get("wctx")),
                row("signedInAs", who.username),
                row("summary", self.title),
                row("detail", &self.detail),
            ],
            ..ErrorPageSpec::default()
        }
    }

    /// The HTML below the sentence.
    fn below(&self, t: &dyn Words, params: &Params) -> String {
        let line = |key: &str| t.html(&format!("wsfedErrors.{key}"), &[]);
        match self.after {
            After::Nothing => String::new(),
            After::Policy => format!("<p>{}</p>", line("policy.note")),
            After::Understands => format!(
                "<h2>{}</h2><ul><li>{}</li><li>{}</li><li>{}</li><li>{}</li>\
                 </ul>",
                line("understands.heading"),
                line("understands.signIn"),
                line("understands.signOut"),
                line("understands.cleanup"),
                line("understands.notImplemented")
            ),
            After::Accepts => format!(
                "<h2>{}</h2><ul>{}</ul><p>{}</p>",
                line("accepts.heading"),
                accepted_wauth()
                    .iter()
                    .map(|v| format!("<li><code>{}</code></li>", escape(v)))
                    .collect::<String>(),
                line("accepts.note")
            ),
            After::Forward(retry) => {
                let multi = model::term("wsfed.wauth", "multipleAuthn");
                let hardware = model::term("wsfed.wauth", "hardwareToken");
                let again = match retry {
                    Retry::HardwarePasskey => {
                        line("forward.retryHardwarePasskey")
                    }
                    Retry::Passkey => line("forward.retryPasskey"),
                    Retry::Key => t.html(
                        "wsfedErrors.forward.retryKey",
                        &[("multi", multi), ("hardware", hardware)],
                    ),
                    Retry::SecondFactor => t.html(
                        "wsfedErrors.forward.retrySecond",
                        &[("multi", multi)],
                    ),
                };
                format!(
                    "<h2>{}</h2><ul><li>{}</li><li>{} <a href=\"{}?{}\">{}\
                     </a></li></ul>",
                    line("forward.heading"),
                    again,
                    line("forward.without"),
                    PASSIVE_PATH,
                    escape(&params.requery(&["wauth", STEP_UP_MARKER])),
                    line("forward.withoutLink")
                )
            }
        }
    }
}
