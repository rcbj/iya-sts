// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERSON'S SECOND FACTORS (`portal/account_mfa.ts`): the authenticator
//! app, the one-time code token, the YubiKey OTP and the recovery codes.
//!
//! Not ported, and answered so: the emailed factor (off by default, and
//! offered to nobody here), a YubiKey claimed out of the hardware token
//! register, and a shown set of recovery codes thrown away before its time
//! (nothing is stored of it, and it expires by itself).

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::hotp::Hotp;
use sts_credentials::js::num;
use sts_credentials::totp::Totp;
use sts_credentials::Verdict;
use sts_mgmt_api::account::{refuse, AccountPorts, Asked, Out};
use tokio::runtime::Handle;

use super::secrets::{detail, or, why};
use super::Account;
use crate::account_events::Change;

const APP: &str = "app";
const TOKEN: &str = "urn:iya:sts:credential-type:hotp-token";
const YUBIKEY: &str = "urn:iya:sts:credential-type:yubikey-otp";

/// The one kind of factor an act is about.
struct Kind {
    /// The audit row's `portal.<name>.…`.
    name: &'static str,
    credential: &'static str,
    /// The factor a session names.
    factor: &'static str,
    /// In a sentence: "You removed your …".
    called: &'static str,
}

const TOTP: Kind = Kind {
    name: "mfa",
    credential: APP,
    factor: "totp",
    called: "authenticator app",
};
const HOTP: Kind = Kind {
    name: "hotp",
    credential: TOKEN,
    factor: "hotp",
    called: "one-time code token",
};
const YUBI: Kind = Kind {
    name: "yubiotp",
    credential: YUBIKEY,
    factor: "yubiotp",
    called: "YubiKey OTP",
};

impl Kind {
    // A hot path, a word: no span.
    fn article(&self) -> &'static str {
        if self.factor == "totp" {
            "an"
        } else {
            "a"
        }
    }
}

fn number(value: &Json, or: i64) -> Json {
    match value.as_f64() {
        Some(n) if n != 0.0 => num(n),
        _ => json!(or),
    }
}

fn picture(uri: &str) -> String {
    sts_http::qr::svg_data_uri(uri).unwrap_or_else(|e| {
        tracing::error!(
            "{}portal: the QR code could not be drawn ({e}), so the \
             enrolment is offered by hand only.",
            tag(codes::STS_PORTAL_0016)
        );
        String::new()
    })
}

impl Account {
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn totp_setup(&self, who: &str, base: &str) -> Json {
        let credentials = &self.shared.deps.credentials;
        let Some(held) = credentials.pending_totp_for(who) else {
            return Json::Null;
        };
        let issuer = credentials.totp().issuer_for(base);
        let secret = held["secret"].as_str().unwrap_or("");
        let uri = Totp::otpauth_uri(
            &issuer,
            who,
            secret,
            held["algorithm"].as_str().unwrap_or(""),
            held["digits"].as_f64().unwrap_or(0.0),
            held["period"].as_f64().unwrap_or(0.0),
        );
        json!({ "grouped": Totp::grouped(secret), "issuer": issuer,
                "qr": picture(&uri), "algorithm": held["algorithm"],
                "digits": held["digits"], "period": held["period"] })
    }

    fn hotp_card(&self, who: &str, held: &Json, base: &str) -> Json {
        let credentials = &self.shared.deps.credentials;
        let live = credentials.hotp().settings();
        let detail = &held["hotpDetail"];
        let setup = credentials.pending_hotp_for(who).map(|pending| {
            let issuer = credentials.totp().issuer_for(base);
            let secret = pending["secret"].as_str().unwrap_or("");
            let digits = number(&pending["digits"], 6);
            let uri = Hotp::otpauth_uri(
                &issuer,
                who,
                secret,
                pending["digits"].as_f64().unwrap_or(0.0),
                pending["counter"].as_f64().unwrap_or(0.0),
            );
            let long = if digits == json!(8) {
                "--digits 8 "
            } else {
                ""
            };
            json!({ "grouped": Totp::grouped(secret), "issuer": issuer,
                    "qr": picture(&uri), "digits": digits,
                    "counter": number(&pending["counter"], 0),
                    "ykman": format!("ykman otp hotp {long}2 {secret}") })
        });
        json!({
            "enrolled": held["hotp"], "usable": held["hotpUsable"],
            "detail": if detail.is_object() {
                json!({ "enrolledAt": number(&detail["enrolledAt"], 0),
                        "lastUsedAt": number(&detail["lastUsedAt"], 0),
                        "digits": number(&detail["digits"], 6),
                        "source": detail["source"],
                        "serial": detail["serial"],
                        "vendor": detail["vendor"],
                        "model": detail["model"] })
            } else {
                Json::Null
            },
            "offered": credentials.hotp().offered(),
            "digits": num(live.digits), "window": num(live.window),
            "resyncWindow": num(live.resync_window),
            "setup": setup,
        })
    }

    fn yubi_card(&self, who: &str, held: &Json) -> Json {
        let credentials = &self.shared.deps.credentials;
        let detail = &held["yubiDetail"];
        let setup = credentials.pending_yubi_for(who).map(|pending| {
            json!({ "publicId": or(&pending["publicId"], json!("")),
                    "ykman": or(&pending["ykman"], json!("")) })
        });
        json!({
            "enrolled": held["yubi"], "usable": held["yubiUsable"],
            "detail": if detail.is_object() {
                json!({ "enrolledAt": number(&detail["enrolledAt"], 0),
                        "lastUsedAt": number(&detail["lastUsedAt"], 0),
                        "publicId": detail["publicId"],
                        "source": detail["source"],
                        "serial": detail["serial"] })
            } else {
                Json::Null
            },
            "offered": credentials.yubiotp().offered(),
            "setup": setup,
        })
    }

    /// `AccountMfa.view()`; `fresh` is a set of recovery codes being shown.
    fn mfa_view(&self, who: &str, base: &str, fresh: Option<&Json>) -> Json {
        let deps = &self.shared.deps;
        let credentials = &deps.credentials;
        let held = self.held_by(who);
        let live = credentials.totp().settings();
        let codes = credentials.backup_codes().settings();
        let doors = credentials.password_only_doors(who);
        let status = &held["backupCodes"];
        let detail = &held["totpDetail"];
        let fresh = fresh.map(|set| {
            let words: Vec<String> = set["codes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .map(|c| credentials.backup_codes().formatted(c, None))
                .collect();
            json!({ "handle": set["handle"],
                    "replacing": set["replacing"] == json!(true),
                    "codes": words })
        });
        json!({
            "username": who,
            "verifiesCredentials": deps.mode.verifies_credentials(),
            "totp": {
                "enrolled": held["totp"], "usable": held["totpUsable"],
                "detail": if detail.is_object() {
                    json!({ "enrolledAt": number(&detail["enrolledAt"], 0),
                            "lastUsedAt": number(&detail["lastUsedAt"], 0),
                            "algorithm":
                                match detail["algorithm"].as_str() {
                                    Some(a) if !a.is_empty() => a,
                                    _ => "SHA1",
                                },
                            "digits": number(&detail["digits"], 6),
                            "period": number(&detail["period"], 30) })
                } else {
                    Json::Null
                },
                "offered": credentials.totp().offered(),
                "digits": num(live.digits), "period": num(live.period),
            },
            "hotp": self.hotp_card(who, &held, base),
            "yubiotp": self.yubi_card(who, &held),
            "doors": { "applies": doors["applies"] == json!(true),
                       "refused": or(&doors["refused"], json!([])) },
            "setup": self.totp_setup(who, base),
            // The emailed second factor (#64) is offered to nobody here,
            // which is what Node answers where no policy allows it.
            "emailFactor": null,
            "codes": {
                "enabled": credentials.backup_codes().offered(),
                "count": num(codes.count), "length": num(codes.length),
                "advised": held["recoveryAdvised"],
                "present": status["present"] == json!(true),
                "usable": status["usable"] == json!(true),
                "why": or(&status["why"], json!("")),
                "remaining": number(&status["remaining"], 0),
                "total": number(&status["total"], 0),
                "generatedAt": number(&status["generatedAt"], 0),
                "lastUsedAt": number(&status["lastUsedAt"], 0),
            },
            "fresh": fresh,
        })
    }

    /// `GET /account-api/mfa`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn mfa(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.mfa_view(asked.who(), asked.base, None))
    }

    fn mfa_refused(
        &self,
        asked: &Asked<'_>,
        status: u16,
        verdict: &Verdict,
        otherwise: (ErrorCode, &str),
    ) -> Out {
        let limited = detail(verdict);
        let sentence = if limited.is_empty() {
            otherwise.1
        } else {
            &limited
        };
        refuse(
            status,
            verdict.code.unwrap_or(otherwise.0),
            why(&verdict.value, sentence),
            json!({ "view": self.mfa_view(asked.who(), asked.base, None) }),
        )
    }

    /// `POST /account-api/mfa`; `None` for an act that is not ported.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_mfa(&self, asked: &Asked<'_>) -> Option<Out> {
        let who = asked.who();
        let credentials = &self.shared.deps.credentials;
        let code = json!(asked.said("code"));
        let run = Handle::current();
        let broken = |e: String| {
            tracing::error!("portal: a second factor's act failed: {e}");
            Verdict::of(json!({ "ok": false }))
        };
        Some(match asked.said("action").as_str() {
            "start" => {
                let begun = credentials.begin_totp_enrolment(who, asked.base);
                self.started(asked, &TOTP, &begun, codes::STS_PORTAL_0022)
            }
            "hotp-start" => {
                let begun = credentials.begin_hotp_enrolment(who, asked.base);
                self.started(asked, &HOTP, &begun, codes::STS_OATH_0008)
            }
            "yubiotp-start" => {
                let begun = credentials.begin_yubi_enrolment(who);
                self.started(asked, &YUBI, &begun, codes::STS_YUBIOTP_0007)
            }
            "remove" => {
                let gone = self.remove_totp(who);
                self.removed(asked, &TOTP, &gone, codes::STS_PORTAL_0021)
            }
            "hotp-remove" => {
                let gone = credentials.remove_hotp(who, None);
                self.removed(asked, &HOTP, &gone, codes::STS_OATH_0007)
            }
            "yubiotp-remove" => {
                let gone = credentials.remove_yubi_otp(who, None);
                self.removed(asked, &YUBI, &gone, codes::STS_YUBIOTP_0006)
            }
            "confirm" => self.confirmed(
                asked,
                &TOTP,
                (codes::STS_PORTAL_0023, "That code is not right."),
                || {
                    credentials
                        .confirm_totp_enrolment(who, &code)
                        .unwrap_or_else(broken)
                },
            ),
            "hotp-confirm" => self.confirmed(
                asked,
                &HOTP,
                (codes::STS_OATH_0003, "That code is not right."),
                || {
                    run.block_on(credentials.confirm_hotp_enrolment(who, &code))
                        .unwrap_or_else(broken)
                },
            ),
            "yubiotp-confirm" => self.confirmed(
                asked,
                &YUBI,
                (codes::STS_YUBIOTP_0003, "That OTP was refused."),
                || {
                    run.block_on(
                        credentials
                            .confirm_yubi_enrolment(who, &asked.said("code")),
                    )
                },
            ),
            "hotp-resync" => self.resynchronised(asked),
            "generate-codes" => self.generate_codes(asked),
            "confirm-codes" => self.keep_codes(asked),
            "discard-codes" => self.discard_codes(asked),
            "yubiotp-claim" => return self.claim_yubikey(asked),
            "email-factor-on" | "email-factor-off" => return None,
            _ => self.mfa_refused(
                asked,
                400,
                &Verdict::of(json!({})),
                (codes::STS_PORTAL_0026, "Nothing was asked for."),
            ),
        })
    }

    fn started(
        &self,
        asked: &Asked<'_>,
        kind: &Kind,
        begun: &Verdict,
        code: ErrorCode,
    ) -> Out {
        if !begun.ok() {
            let or = if kind.factor == "totp" {
                "The setup could not be started."
            } else {
                "It could not be started."
            };
            return self.mfa_refused(asked, 400, begun, (code, or));
        }
        self.record(
            asked,
            json!({
                "action": format!("portal.{}.started", kind.name),
                "summary": format!("{} started setting up {} {}", asked.who(),
                                   kind.article(), kind.called),
            }),
        );
        Out::ok(json!({ "ok": true }))
    }

    fn removed(
        &self,
        asked: &Asked<'_>,
        kind: &Kind,
        gone: &Verdict,
        code: ErrorCode,
    ) -> Out {
        if !gone.ok() {
            let or = (code, "It could not be removed.");
            return self.mfa_refused(asked, 400, gone, or);
        }
        let who = asked.who();
        let ended = self.end_factor_sessions(
            who,
            &json!({ "kind": kind.factor }),
            &format!("the {}", kind.called),
        );
        let own = if kind.factor == "totp" { "own " } else { "" };
        self.record(
            asked,
            json!({
                "action": format!("portal.{}.removed", kind.name),
                "summary": format!("{who} removed their {own}{}", kind.called),
                "detail": { "sessionsEnded": ended.count },
            }),
        );
        self.changed(
            who,
            json!({
                "credentialType": kind.credential, "changeType": "delete",
                "reasonAdmin": format!("{who} removed their {}.", kind.called),
                "reasonUser": format!("You removed your {}.", kind.called),
            }),
        );
        let key = format!("portal.done.{}Removed", kind.factor);
        ended.answer(self.done_text(who, &key))
    }

    // The limit on guesses, the act, and what is recorded of it.
    fn confirmed(
        &self,
        asked: &Asked<'_>,
        kind: &Kind,
        refusal: (ErrorCode, &str),
        act: impl FnOnce() -> Verdict,
    ) -> Out {
        let who = asked.who();
        let allowed = self.attempt("mfa-code", asked);
        if !allowed.ok() {
            let or = (codes::STS_PORTAL_0018, "");
            return self.mfa_refused(asked, 429, &allowed, or);
        }
        let done = act();
        let a = format!("{} {}", kind.article(), kind.called);
        if !done.ok() {
            let mut row = json!({
                "action": format!("portal.{}.refused", kind.name),
                "outcome": "failure",
                "errorCode": done.code.unwrap_or(refusal.0).as_str(),
                "summary": format!("{a} setup was not confirmed"),
            });
            if kind.factor != "yubiotp" {
                row["detail"] = json!({ "reason": done.reason() });
            }
            self.record(asked, row);
            return self.mfa_refused(asked, 400, &done, refusal);
        }
        self.record(
            asked,
            json!({
                "action": format!("portal.{}.enrolled", kind.name),
                "summary": format!("{who} set up {a} as a second factor"),
            }),
        );
        self.changed(
            who,
            json!({
                "credentialType": kind.credential, "changeType": "create",
                "reasonAdmin": format!("{who} set up {a}."),
                "reasonUser": format!("You set up {a}."),
            }),
        );
        self.succeeded("mfa-code", asked);
        let bare = done.value["recoveryAdvised"] == json!(true)
            && kind.factor != "yubiotp";
        let end = if bare { "SetUpNoCodes" } else { "SetUp" };
        self.done(who, &format!("portal.done.{}{end}", kind.factor))
    }

    /// A YubiKey an administrator imported, taken by its serial and an OTP
    /// it types now.
    fn claim_yubikey(&self, asked: &Asked<'_>) -> Option<Out> {
        let family = self.shared.hardware_tokens.get()?.upgrade()?;
        let who = asked.who();
        let allowed = self.attempt("mfa-code", asked);
        if !allowed.ok() {
            let or = (codes::STS_PORTAL_0018, "");
            return Some(self.mfa_refused(asked, 429, &allowed, or));
        }
        let (serial, otp) = (asked.said("serial"), asked.said("code"));
        let done = family.yubi.claim(who, &serial, &otp);
        if let Err(no) = Handle::current().block_on(done) {
            self.record(
                asked,
                json!({
                    "action": "portal.yubiotp.claim-refused",
                    "outcome": "failure", "errorCode": no.code.as_str(),
                    "summary": "a YubiKey OTP was not claimed",
                }),
            );
            let none = Verdict::of(json!({ "ok": false }));
            let or = (no.code, no.why.as_str());
            return Some(self.mfa_refused(asked, 400, &none, or));
        }
        let by = sts_credentials::oath_tokens::Actor {
            name: who.to_string(),
            via: "claim".into(),
        };
        family.yubi.register_with(&family.tokens, &serial, who, &by);
        self.succeeded("mfa-code", asked);
        self.record(
            asked,
            json!({
                "action": "portal.yubiotp.claimed",
                "summary": format!("{who} claimed a YubiKey OTP"),
            }),
        );
        self.changed(
            who,
            json!({
                "credentialType": YUBI.credential, "changeType": "create",
                "reasonAdmin": format!("{who} claimed a YubiKey OTP."),
                "reasonUser": "You claimed a YubiKey OTP.",
            }),
        );
        let message = self.said(who, "portal.done.yubiotpClaimed");
        Some(Out::ok(json!({ "ok": true, "message": message })))
    }

    fn resynchronised(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let allowed = self.attempt("mfa-code", asked);
        if !allowed.ok() {
            let or = (codes::STS_PORTAL_0018, "");
            return self.mfa_refused(asked, 429, &allowed, or);
        }
        let (one, two) =
            (json!(asked.said("code")), json!(asked.said("code2")));
        let credentials = &self.shared.deps.credentials;
        let done = Handle::current()
            .block_on(credentials.resync_hotp(who, &one, &two))
            .unwrap_or_else(|e| {
                tracing::error!("portal: a resynchronisation failed: {e}");
                Verdict::of(json!({ "ok": false }))
            });
        if !done.ok() {
            let code = done.code.unwrap_or(codes::STS_OATH_0003);
            self.record(asked, json!({
                "action": "portal.hotp.resync-refused", "outcome": "failure",
                "errorCode": code.as_str(),
                "summary": "a one-time code token was not resynchronised",
                "detail": { "reason": done.reason() },
            }));
            let or = (code, "That code is not right.");
            return self.mfa_refused(asked, 400, &done, or);
        }
        self.succeeded("mfa-code", asked);
        self.record(
            asked,
            json!({
                "action": "portal.hotp.resynced",
                "summary":
                    format!("{who} resynchronised their one-time code token"),
                "detail": { "ahead": number(&done.value["drift"], 0) },
            }),
        );
        let message = self.said(who, "portal.done.hotpResynced");
        Out::ok(json!({ "ok": true, "message": message }))
    }

    fn generate_codes(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let credentials = &self.shared.deps.credentials;
        let begun = credentials.begin_backup_codes(who, None, None);
        let set = &begun.value;
        let many = set["codes"].as_array().map_or(0, Vec::len);
        let code = begun.code.unwrap_or(codes::STS_PORTAL_0024);
        let mut row = json!({
            "action": "portal.mfa.backup-codes.generated",
            "detail": { "count": many,
                        "replacing": set["replacing"] == json!(true) },
        });
        if !begun.ok() {
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(code.as_str());
            row["summary"] = json!(format!(
                "{who} asked for a set of recovery codes and none could be \
                 generated"
            ));
            row["detail"]["errors"] = set["errors"].clone();
            self.record(asked, row);
            let or = (code, "They could not be generated.");
            return self.mfa_refused(asked, 400, &begun, or);
        }
        row["summary"] = json!(format!(
            "{who} generated a set of recovery codes and is being shown it; \
             nothing is stored until they confirm"
        ));
        self.record(asked, row);
        let view = self.mfa_view(who, asked.base, Some(set));
        Out::ok(json!({ "ok": true, "view": view }))
    }

    fn keep_codes(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let credentials = &self.shared.deps.credentials;
        let stored =
            credentials.confirm_backup_codes(who, &asked.said("handle"));
        let total = number(&stored.value["total"], 0);
        let code = stored.code.unwrap_or(codes::STS_PORTAL_0025);
        let mut row = json!({
            "action": "portal.mfa.backup-codes.confirmed",
            "summary": format!("{who} confirmed they had saved their \
                                recovery codes, and the hashes were stored"),
            "detail": { "total": total },
        });
        if !stored.ok() {
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(code.as_str());
            row["summary"] = json!(format!(
                "{who} tried to confirm a set of recovery codes and it could \
                 not be stored"
            ));
            row["detail"]["errors"] = stored.value["errors"].clone();
            self.record(asked, row);
            // The set is still held where the write failed, and the person
            // may have written it down: it is drawn again.
            let handle = asked.said("handle");
            let held =
                credentials
                    .pending_backup_codes_for(who, &handle)
                    .map(|set| {
                        json!({ "ok": true, "handle": handle,
                            "codes": set["codes"] })
                    });
            let why = why(&stored.value, "They could not be stored.");
            let view = self.mfa_view(who, asked.base, held.as_ref());
            return refuse(400, code, why, json!({ "view": view }));
        }
        self.shared
            .deps
            .signals
            .say(Change::RecoveryInformation(json!({
                "username": who, "via": "portal", "changeType": "create",
                "initiatingEntity": "user" })));
        self.record(asked, row);
        let many = total.to_string();
        let message = format!(
            "{} {}",
            self.text(who, "portal.done.codesSaved", &[("n", &many)]),
            self.said(who, "portal.done.endOthers")
        );
        Out::ok(json!({ "ok": true, "message": message }))
    }

    fn discard_codes(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let credentials = &self.shared.deps.credentials;
        credentials.discard_backup_codes(who, &asked.said("handle"));
        self.record(
            asked,
            json!({
                "action": "portal.mfa.backup-codes.discarded",
                "summary": format!("{who} threw away a set of recovery codes \
                                    without storing it"),
                "detail": {},
            }),
        );
        let message = format!(
            "{} {}",
            self.said(who, "portal.done.codesDiscarded"),
            self.said(who, "portal.done.endOthers")
        );
        Out::ok(json!({ "ok": true, "message": message }))
    }
}
