// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ONE-TIME CODES BESIDE THE AUTHENTICATOR APP (#1955 P4, P5): a
//! person's HOTP token (`stsHotpCredential`) and YubiKey OTP
//! (`stsYubiOtpCredential`), and the one door that checks "a one-time code"
//! of any of the three kinds.
//!
//! **A CODE IS SPENT BY COMPARE-AND-SET IN THE STORE, BEFORE THE ENTRY IS
//! WRITTEN.** Of two uses of one code at the same moment, on one node or on
//! two, exactly one advances the counter; the other is a replay. The entry's
//! own counter is only where the look-ahead starts and what a page shows,
//! and one that is behind never accepts a spent code.
//!
//! **AFTER THE STORE ANSWERED, THE ENTRY IS READ AGAIN** before it is
//! written. The answer was waited for, and a credential an administrator
//! removed, or a person enrolled again, meanwhile must not be put back by
//! the use that was under way: that use is refused.
//!
//! **AN ENTRY THAT COULD NOT BE READ HOLDS A FACTOR**
//! ([`Credentials::holds_one_time_code`]). "None held" would let the
//! password alone through.

use serde_json::{json, Value as Json};
use sts_core::counters::Advance;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

use super::{coded, errors, trimmed, Credentials, TOTP_REPLAY_DOOR};
use crate::js;
use crate::ports::Hook;
use crate::yubiotp::{YubiOtp, SHAPE};
use crate::Verdict;

pub const HOTP_ATTRIBUTE: &str = "stsHotpCredential";
pub const YUBI_ATTRIBUTE: &str = "stsYubiOtpCredential";
/// The scopes a code is spent under. The values are Node's: the two share
/// one store.
pub const TOTP_STEP_SCOPE: &str = "authn.totp-step";
pub const HOTP_COUNTER_SCOPE: &str = "authn.hotp-counter";
pub const YUBI_COUNTER_SCOPE: &str = "authn.yubiotp-counter";

const UNREADABLE: &str = "the stored value is not readable";
const OTHER_KEY: &str =
    "the stored secret is sealed under a different key-encryption key";
const UNCHECKED: &str =
    "That code could not be checked just now. Try the next one in a moment.";

fn refused(code: ErrorCode, reason: &str, detail: String) -> Verdict {
    coded(
        code,
        json!({ "ok": false, "reason": reason, "detail": detail }),
    )
}

fn unusable(why: &str) -> Json {
    json!({ "unusable": true, "why": why })
}

fn is_unusable(record: &Json) -> bool {
    js::truthy_opt(record.get("unusable"))
}

fn text(record: &Json, key: &str) -> String {
    js::string_or_empty(record.get(key))
}

/// A refusal of a check, as an enrolment's `{ reason, errors }`.
fn as_errors(verdict: Verdict, fallback: ErrorCode) -> Verdict {
    coded(
        verdict.code.unwrap_or(fallback),
        json!({ "ok": false, "reason": verdict.reason(),
                "errors": [verdict.value["detail"]] }),
    )
}

/// `{ …member || fallback }` of a record, for `mechanismsFor()`.
fn detail(record: &Json, members: &[(&str, Json)]) -> Json {
    let mut out = serde_json::Map::new();
    for (key, fallback) in members {
        let held = record.get(*key).filter(|v| js::truthy(v));
        out.insert((*key).to_string(), held.unwrap_or(fallback).clone());
    }
    Json::Object(out)
}

impl Credentials {
    // -----------------------------------------------------------------------
    // What a person holds.
    // -----------------------------------------------------------------------

    fn read_code(&self, name: &str, kind: &str) -> Hook<Option<String>> {
        let Some(directory) = &self.d.directory else {
            return Ok(None);
        };
        let (read, code) = match kind {
            "hotp" => (directory.read_hotp(name), codes::STS_OATH_0011),
            _ => (directory.read_yubi(name), codes::STS_YUBIOTP_0010),
        };
        read.map(|r| r.filter(|raw| !raw.is_empty()))
            .inspect_err(|e| {
                tracing::error!(
                    "{}credentials: reading the {} credential of {} threw: {}",
                    tag(code),
                    kind,
                    name,
                    e
                );
            })
    }

    /// Whether this person holds a one-time code of any kind, **or could
    /// hold one and could not be read**.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn holds_one_time_code(&self, username: &str) -> bool {
        let name = trimmed(username);
        let app = match &self.d.directory {
            None => false,
            Some(d) => !matches!(d.read_totp(&name),
                                 Ok(ref v) if v.as_deref()
                                     .unwrap_or("").is_empty()),
        };
        let held = |kind| !matches!(self.read_code(&name, kind), Ok(None));
        app || held("hotp") || held("yubi")
    }

    /// The record parsed and its secret opened, `{ unusable, why }`, or
    /// none.
    fn code_record(&self, name: &str, kind: &str) -> Option<Json> {
        let raw = match self.read_code(name, kind) {
            Ok(raw) => raw?,
            Err(_) => return Some(unusable("the directory could not be read")),
        };
        let mut parsed = match serde_json::from_str::<Json>(&raw) {
            Ok(p) if p.is_object() => p,
            _ => {
                tracing::warn!(
                    "credentials: the {} credential on {} is not JSON this \
                     service wrote; it is reported unusable.",
                    kind,
                    name
                );
                return Some(unusable(UNREADABLE));
            }
        };
        if js::truthy_opt(parsed.get("sealed")) {
            let purpose = format!("{kind}-secret");
            let opened = self.d.keystore.open_bound(
                &text(&parsed, "secret"),
                &purpose,
                &self.secret_bindings(name, &purpose),
            );
            let Some(opened) = opened.filter(|s| !s.is_empty()) else {
                tracing::warn!(
                    "credentials: the {} secret of {} will not open under \
                     this process's key-encryption key; reported UNUSABLE \
                     rather than absent.",
                    kind,
                    name
                );
                let mut out = unusable(OTHER_KEY);
                if kind == "yubiotp" {
                    out["publicId"] = json!(text(&parsed, "publicId"));
                    out["id"] = json!(text(&parsed, "id"));
                }
                return Some(out);
            };
            parsed["secret"] = json!(opened);
        }
        Some(parsed)
    }

    /// `hotpOf(username)`: the HOTP credential with its secret opened, `{
    /// unusable, why }` for one that cannot be read, or none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn hotp_of(&self, username: &str) -> Option<Json> {
        self.code_record(&trimmed(username), "hotp")
    }

    /// The YubiKey OTP credential with its AES key and private identity
    /// opened into `k` and `p`.
    fn yubi_of(&self, name: &str) -> Option<Json> {
        let mut record = self.code_record(name, "yubiotp")?;
        if is_unusable(&record) {
            return Some(record);
        }
        let inner: Json = serde_json::from_str(&text(&record, "secret"))
            .unwrap_or(Json::Null);
        let (k, p) = (text(&inner, "k"), text(&inner, "p"));
        if k.is_empty() || p.is_empty() {
            let mut out = unusable(UNREADABLE);
            out["publicId"] = json!(text(&record, "publicId"));
            return Some(out);
        }
        record["k"] = json!(k);
        record["p"] = json!(p);
        Some(record)
    }

    /// `hotpStatusOf(username)`: the record without its secret.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn hotp_status_of(&self, username: &str) -> Option<Json> {
        self.hotp_of(username).map(without_secret)
    }

    /// `yubiStatusOf(username)`: the record without its secret.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn yubi_status_of(&self, username: &str) -> Option<Json> {
        self.code_record(&trimmed(username), "yubiotp")
            .map(without_secret)
    }

    /// The one-time code members of `mechanismsFor(username)`: `totp`,
    /// `hotp` and `yubi`, each with `…Usable` and `…Detail`, and
    /// `oneTimeCode`, which is what a sign-in's code step asks for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn one_time_code_mechanisms(&self, username: &str) -> Json {
        let name = trimmed(username);
        let zero = || json!(0);
        let none = || json!("");
        let no = || json!(false);
        let mut out = serde_json::Map::new();
        let mut put = |key: &str, held: Option<Json>, shown: &[_]| {
            let usable = held.as_ref().is_some_and(|r| !is_unusable(r));
            out.insert(key.into(), json!(held.is_some()));
            out.insert(format!("{key}Usable"), json!(usable));
            let shown = held.map_or(Json::Null, |r| detail(&r, shown));
            out.insert(format!("{key}Detail"), shown);
        };
        put(
            "totp",
            self.totp_of(&name),
            &[
                ("enrolledAt", zero()),
                ("lastUsedAt", zero()),
                ("algorithm", none()),
                ("digits", zero()),
                ("period", zero()),
                ("sealed", no()),
                ("unusable", no()),
                ("why", none()),
            ],
        );
        put(
            "hotp",
            self.hotp_status_of(&name),
            &[
                ("enrolledAt", zero()),
                ("lastUsedAt", zero()),
                ("digits", zero()),
                ("counter", zero()),
                ("sealed", no()),
                ("unusable", no()),
                ("why", none()),
                ("source", json!("enrolled")),
                ("token", none()),
                ("serial", none()),
                ("vendor", none()),
                ("model", none()),
            ],
        );
        put(
            "yubi",
            self.yubi_status_of(&name),
            &[
                ("enrolledAt", zero()),
                ("lastUsedAt", zero()),
                ("publicId", none()),
                ("source", json!("enrolled")),
                ("serial", none()),
                ("sealed", no()),
                ("unusable", no()),
                ("why", none()),
            ],
        );
        out.insert(
            "oneTimeCode".into(),
            json!(self.holds_one_time_code(&name)),
        );
        Json::Object(out)
    }

    /// Whether the entry still holds the credential `id`, asked after the
    /// store was waited for.
    fn still_holds(&self, name: &str, kind: &str, id: &str) -> bool {
        matches!(self.read_code(name, kind), Ok(Some(raw))
            if serde_json::from_str::<Json>(&raw)
                .is_ok_and(|r| text(&r, "id") == id))
    }

    // -----------------------------------------------------------------------
    // The HOTP token.
    // -----------------------------------------------------------------------

    fn write_hotp_record(&self, name: &str, record: &Json) -> Verdict {
        let Some(directory) = &self.d.directory else {
            return errors(
                codes::STS_OATH_0012,
                "No credential store is installed, so a one-time code token \
                 cannot be kept."
                    .to_string(),
            );
        };
        let mut out = record.clone();
        let persists = self.d.keystore.persists();
        if persists {
            let bindings = self.secret_bindings(name, "hotp-secret");
            let Some(sealed) = self.d.keystore.seal_bound(
                &text(&out, "secret"),
                "hotp-secret",
                "cell",
                bindings.first().map(String::as_str),
            ) else {
                tracing::error!(
                    "{}credentials: the HOTP secret of {} could not be \
                     sealed, so it was NOT written.",
                    tag(codes::STS_OATH_0010),
                    name
                );
                return errors(
                    codes::STS_OATH_0010,
                    "The shared secret could not be encrypted, so it was not \
                     stored."
                        .to_string(),
                );
            };
            out["secret"] = json!(sealed);
        }
        out["sealed"] = json!(persists);
        match directory.write_hotp(name, Some(&out.to_string())) {
            Err(e) => {
                tracing::error!(
                    "{}credentials: writing the HOTP credential of {} threw: \
                     {}",
                    tag(codes::STS_OATH_0011),
                    name,
                    e
                );
                errors(
                    codes::STS_OATH_0011,
                    "The credential store refused the write.".to_string(),
                )
            }
            Ok(false) => errors(
                codes::STS_AUTHN_0061,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory."
                ),
            ),
            Ok(true) => Verdict::of(json!({ "ok": true })),
        }
    }

    /// `beginHotpEnrolment(username, { base })`: a secret minted into the
    /// pending store, its counter at 0; nothing is on the entry until a
    /// code confirms it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn begin_hotp_enrolment(&self, username: &str, base: &str) -> Verdict {
        let name = trimmed(username);
        if self.d.directory.is_none() {
            return errors(
                codes::STS_OATH_0012,
                "No credential store is installed, so a one-time code token \
                 cannot be enrolled."
                    .to_string(),
            );
        }
        let live = self.hotp.settings();
        if !live.enabled {
            return errors(
                codes::STS_OATH_0008,
                "One-time code tokens (HOTP) are turned off on this service \
                 (the authentication policy)."
                    .to_string(),
            );
        }
        if name.is_empty() || js::has_control(&name) {
            return errors(
                codes::STS_OATH_0013,
                "There is no person to enrol a token for.".to_string(),
            );
        }
        if !self.d.env.predicate("autoCreates") && !self.entry_exists(&name) {
            return errors(
                codes::STS_OATH_0014,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory. In product mode every referenced object must \
                     exist first."
                ),
            );
        }
        let secret = self.totp.generate_secret(None);
        let expires = self.now() + self.totp.settings().enrolment_ttl_ms;
        self.hold_pending(
            "hotp",
            &name,
            json!({ "kind": "hotp", "secret": secret, "algorithm": "SHA1",
                    "digits": js::num(live.digits), "counter": 0,
                    "expires": js::num(expires) }),
        );
        let issuer = self.totp.issuer_for(base);
        tracing::info!(
            "credentials: an HOTP enrolment was started for {}. Nothing is \
             stored until a code confirms it.",
            name
        );
        let eight = if live.digits == 8.0 {
            "--digits 8 "
        } else {
            ""
        };
        Verdict::of(json!({ "ok": true, "username": name, "secret": secret,
            "issuer": issuer, "grouped": crate::totp::Totp::grouped(&secret),
            "algorithm": "SHA1", "digits": js::num(live.digits),
            "counter": 0,
            "uri": crate::hotp::Hotp::otpauth_uri(
                &issuer, &name, &secret, live.digits, 0.0),
            "ykman": format!("ykman otp hotp {eight}2 {secret}"),
            "expiresAt": js::num(expires) }))
    }

    /// `pendingHotpFor(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pending_hotp_for(&self, username: &str) -> Option<Json> {
        self.pending_code("hotp", username)
    }

    /// `abandonHotpEnrolment(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn abandon_hotp_enrolment(&self, username: &str) {
        self.abandon_code("hotp", username);
    }

    /// The key of a pending enrolment of `kind`, beside the authenticator
    /// app's in one store: no name in that store has a capital letter. Every
    /// database can store it, which a NUL would not let PostgreSQL do.
    fn code_key(kind: &str, username: &str) -> String {
        let kind = kind.to_ascii_uppercase();
        format!("{kind} {}", Credentials::pending_key_of(username))
    }

    fn hold_pending(&self, kind: &str, name: &str, held: Json) {
        self.sweep_pending(&self.d.pending.totp);
        self.d
            .pending
            .totp
            .in_realm(&self.d.env.realm_id())
            .set(&Credentials::code_key(kind, name), held);
    }

    fn pending_code(&self, kind: &str, username: &str) -> Option<Json> {
        self.sweep_pending(&self.d.pending.totp);
        let view = self.d.pending.totp.in_realm(&self.d.env.realm_id());
        view.get(&Credentials::code_key(kind, username))
    }

    fn abandon_code(&self, kind: &str, username: &str) {
        let view = self.d.pending.totp.in_realm(&self.d.env.realm_id());
        let key = Credentials::code_key(kind, username);
        if view.has(&key) {
            view.delete(&key);
        }
    }

    /// The counter of one credential raised in the ambient realm.
    async fn raise(&self, scope: &str, key: &str, value: i64) -> Advance {
        let realm = self.d.env.realm_id();
        self.d.counters.advance(scope, key, value, &realm).await
    }

    /// `confirmHotpEnrolment(username, code)`: the first code proves the
    /// token holds the secret. Its counter is SPENT before the record is
    /// kept, so the code that confirmed cannot also sign anybody in.
    #[tracing::instrument(level = "debug", skip(self, code))]
    pub async fn confirm_hotp_enrolment(
        &self,
        username: &str,
        code: &Json,
    ) -> Result<Verdict, String> {
        let name = trimmed(username);
        let Some(held) = self.pending_hotp_for(&name) else {
            return Ok(coded(
                codes::STS_OATH_0009,
                json!({ "ok": false, "reason": "expired", "errors":
                    ["That enrolment has expired. Start again."] }),
            ));
        };
        let verdict = self.hotp.verify(&held, code, None)?;
        if !verdict.ok() {
            return Ok(as_errors(verdict, codes::STS_OATH_0003));
        }
        let id = format!("hotp-{}", self.random_id());
        let next = js::number(&verdict.value["next"]) as i64;
        if self.raise(HOTP_COUNTER_SCOPE, &id, next).await != Advance::Ok {
            return Ok(coded(
                codes::STS_OATH_0006,
                json!({ "ok": false, "reason": "store",
                        "errors": [UNCHECKED] }),
            ));
        }
        let now = js::num(self.now());
        let written = self.write_hotp_record(
            &name,
            &json!({ "id": id, "secret": held["secret"],
                "algorithm": js::string_or(held.get("algorithm"), "SHA1"),
                "digits": held["digits"], "counter": next,
                "enrolledAt": now, "lastUsedAt": now, "source": "enrolled",
                "label": "one-time code token" }),
        );
        if !written.ok() {
            return Ok(written);
        }
        self.abandon_hotp_enrolment(&name);
        tracing::info!(
            "credentials: {} enrolled a one-time code token (HOTP) as a \
             second factor.",
            name
        );
        let advised =
            self.backup.offered() && self.backup_codes_of(&name).is_none();
        Ok(Verdict::of(json!({ "ok": true, "username": name,
            "kind": "hotp", "recoveryAdvised": advised })))
    }

    fn random_id(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(self.d.env.random_bytes(16))
    }

    /// `removeHotp(username, { onlyToken })`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_hotp(
        &self,
        username: &str,
        only_token: Option<&str>,
    ) -> Verdict {
        let name = trimmed(username);
        self.abandon_hotp_enrolment(&name);
        let held = self.hotp_status_of(&name);
        let (Some(held), Some(directory)) = (held, &self.d.directory) else {
            return errors(
                codes::STS_OATH_0007,
                format!("No one-time code token is enrolled for {name}."),
            );
        };
        if only_token
            .is_some_and(|t| !t.is_empty() && text(&held, "token") != t)
        {
            return errors(
                codes::STS_OATH_0007,
                format!(
                    "The one-time code credential of {name} is not that \
                     token's."
                ),
            );
        }
        if let Err(e) = directory.write_hotp(&name, None) {
            tracing::error!(
                "{}credentials: removing the HOTP credential of {} threw: {}",
                tag(codes::STS_OATH_0011),
                name,
                e
            );
            return errors(
                codes::STS_OATH_0011,
                "The credential store refused the write.".to_string(),
            );
        }
        tracing::info!(
            "credentials: the HOTP credential of {} was removed.",
            name
        );
        Verdict::of(json!({ "ok": true, "username": name }))
    }

    /// `installImportedOath(username, token)`: an imported token's secret as
    /// the person's credential of its kind, in place of the one they had.
    /// `token` is the inventory's row with its secret open, `lastCounter`
    /// the step a claim's code spent, and `claim` whether it is a claim.
    ///
    /// The stored counter is the NEXT one, so everything below a token's
    /// counter is spent. One the store has HIGHER (it was assigned before)
    /// starts from the store's: a code spent under one holder is not good
    /// under the next. A CLAIM whose code the store is past is refused: that
    /// code proves nothing about who holds the token now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn install_imported_oath(
        &self,
        username: &str,
        token: &Json,
    ) -> Verdict {
        let name = trimmed(username);
        let key = text(token, "key");
        let whole = |member: &str| {
            js::number_or_fallback(token.get(member), 0.0)
                .floor()
                .max(0.0)
        };
        let or = |member: &str, instead: f64| {
            js::num(js::number_or_fallback(token.get(member), instead))
        };
        let mut record = json!({
            "source": "pskc-import", "token": key,
            "vendor": text(token, "vendor"),
            "serial": text(token, "serial"),
            "model": text(token, "model"),
            "secret": text(token, "secret"),
            "algorithm": js::string_or(token.get("algorithm"), "SHA1"),
            "digits": or("digits", 6.0),
            "enrolledAt": js::num(self.now()), "lastUsedAt": 0,
            "label": format!("hardware token {}", text(token, "serial")),
        });
        if token["kind"] == "totp" {
            record["period"] = or("period", 30.0);
            record["lastCounter"] = js::num(whole("lastCounter"));
            return self.write_totp_record(&name, &record);
        }
        let id = format!("pskc:{key}");
        let mut counter = whole("counter") as i64;
        if counter > 0 {
            match self.raise(HOTP_COUNTER_SCOPE, &id, counter).await {
                Advance::Ok => {}
                Advance::Unproved(why) => {
                    tracing::debug!("the counter was not recorded: {why}");
                    return errors(
                        codes::STS_OATH_0006,
                        "The token's counter could not be recorded just \
                         now. Try again."
                            .to_string(),
                    );
                }
                Advance::Behind(_) if token["claim"] == json!(true) => {
                    return errors(
                        codes::STS_OATH_0051,
                        "That code was already used. Press the token for a \
                         new code and claim it again."
                            .to_string(),
                    );
                }
                Advance::Behind(highest) => counter = counter.max(highest),
            }
        }
        record["id"] = json!(id);
        record["counter"] = json!(counter);
        self.write_hotp_record(&name, &record)
    }

    fn no_hotp(name: &str) -> Verdict {
        refused(
            codes::STS_OATH_0007,
            "none",
            format!("No one-time code token is enrolled for {name}."),
        )
    }

    /// `hotpSpend()`: a matched counter spent, then the entry written.
    async fn hotp_spend(
        &self,
        name: &str,
        mut record: Json,
        verdict: &Verdict,
    ) -> Verdict {
        let id = text(&record, "id");
        let next = js::number(&verdict.value["next"]) as i64;
        match self.raise(HOTP_COUNTER_SCOPE, &id, next).await {
            Advance::Ok => {}
            Advance::Behind(highest) => {
                tracing::warn!(
                    "credentials: an HOTP code for {} matched counter {} and \
                     was REFUSED: counter {} or later has already been \
                     accepted, by another node or a request racing this one.",
                    name,
                    next - 1,
                    highest - 1
                );
                self.d.observers.failure(
                    name,
                    TOTP_REPLAY_DOOR,
                    codes::STS_AUTHN_0106.as_str(),
                );
                return refused(
                    codes::STS_OATH_0005,
                    "replay",
                    "That code has already been used. Press your token again \
                     for a new one."
                        .to_string(),
                );
            }
            Advance::Unproved(why) => {
                tracing::error!(
                    "{}credentials: an HOTP code for {} matched and could \
                     not be proved unspent ({}), so it was refused.",
                    tag(codes::STS_OATH_0006),
                    name,
                    why
                );
                return refused(
                    codes::STS_OATH_0006,
                    "store",
                    UNCHECKED.to_string(),
                );
            }
        }
        if !self.still_holds(name, "hotp", &id) {
            return Credentials::no_hotp(name);
        }
        record["counter"] = json!(next);
        record["lastUsedAt"] = js::num(self.now());
        if !self.write_hotp_record(name, &record).ok() {
            // Not a refusal: the counter is spent in the store, which is
            // the defence; the entry is only behind.
            tracing::error!(
                "{}credentials: the HOTP counter of {} was spent in the \
                 store and could not be written to the entry.",
                tag(codes::STS_OATH_0011),
                name
            );
        }
        Verdict::of(json!({ "ok": true, "kind": "hotp",
            "counter": verdict.value["counter"],
            "drift": verdict.value["ahead"],
            "hardware": self.oath_hardware(name, "hotp", &record) }))
    }

    /// `verifyHotpAsync(username, code)`: by look-ahead, and spent.
    #[tracing::instrument(level = "debug", skip(self, code))]
    pub async fn verify_hotp(
        &self,
        username: &str,
        code: &Json,
    ) -> Result<Verdict, String> {
        let name = trimmed(username);
        let Some(record) = self.hotp_of(&name) else {
            return Ok(Credentials::no_hotp(&name));
        };
        if is_unusable(&record) {
            tracing::error!(
                "{}credentials: {} holds an HOTP credential this process \
                 cannot read ({}); refused rather than let through on one \
                 factor.",
                tag(codes::STS_OATH_0002),
                name,
                text(&record, "why")
            );
            return Ok(refused(
                codes::STS_OATH_0002,
                "unusable",
                "Your one-time code token cannot be read by this service, so \
                 it cannot be checked. An administrator has to clear it."
                    .to_string(),
            ));
        }
        let verdict = self.hotp.verify(&record, code, None)?;
        if !verdict.ok() {
            return Ok(verdict);
        }
        Ok(self.hotp_spend(&name, record, &verdict).await)
    }

    /// `resyncHotpAsync(username, first, second)`: two consecutive codes,
    /// both spent.
    #[tracing::instrument(level = "debug", skip(self, first, second))]
    pub async fn resync_hotp(
        &self,
        username: &str,
        first: &Json,
        second: &Json,
    ) -> Result<Verdict, String> {
        let name = trimmed(username);
        let Some(record) = self.hotp_of(&name) else {
            return Ok(Credentials::no_hotp(&name));
        };
        if is_unusable(&record) {
            return Ok(refused(
                codes::STS_OATH_0002,
                "unusable",
                "Your one-time code token cannot be read by this service."
                    .to_string(),
            ));
        }
        let verdict = self.hotp.resync(&record, first, second)?;
        if !verdict.ok() {
            return Ok(verdict);
        }
        Ok(self.hotp_spend(&name, record, &verdict).await)
    }

    // -----------------------------------------------------------------------
    // The YubiKey OTP. This service holds its AES key, so a code from it is
    // `otp` and never evidence of hardware.
    // -----------------------------------------------------------------------

    /// `indexPublicId()`: a public identity is one person's.
    fn index_public_id(&self, public_id: &str, row: Json) -> Verdict {
        let _one = self
            .yubi_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let view = self.public_ids();
        let holder = view.get(public_id).map(|h| text(&h, "username"));
        if holder.is_some_and(|h| !h.is_empty() && h != text(&row, "username"))
        {
            return errors(
                codes::STS_YUBIOTP_0026,
                "That YubiKey public identity is already enrolled for \
                 somebody else."
                    .to_string(),
            );
        }
        view.set(public_id, row);
        Verdict::of(json!({ "ok": true }))
    }

    fn public_ids(&self) -> sts_core::realm_store::RealmView<Json> {
        let ids = &self.d.pending.yubi_public_ids;
        ids.in_realm(&self.d.env.realm_id())
    }

    /// Whose public identity it is (`lookupPublicId()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn yubi_holder(&self, public_id: &str) -> Option<String> {
        let held = self.public_ids().get(public_id)?;
        Some(text(&held, "username")).filter(|who| !who.is_empty())
    }

    /// `dropPublicId()`: only the row of the credential named.
    fn drop_public_id(&self, public_id: &str, credential_id: &str) {
        let _one = self
            .yubi_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let view = self.public_ids();
        if view.get(public_id).is_some_and(|held| {
            credential_id.is_empty()
                || text(&held, "credentialId") == credential_id
        }) {
            view.delete(public_id);
        }
    }

    fn write_yubi_record(&self, name: &str, record: &Json) -> Verdict {
        let Some(directory) = &self.d.directory else {
            return errors(
                codes::STS_YUBIOTP_0011,
                "No credential store is installed, so a YubiKey OTP cannot \
                 be kept."
                    .to_string(),
            );
        };
        let clear = json!({ "k": record["k"], "p": record["p"] }).to_string();
        let mut out = record.clone();
        if let Some(o) = out.as_object_mut() {
            o.shift_remove("k");
            o.shift_remove("p");
        }
        let persists = self.d.keystore.persists();
        if persists {
            let bindings = self.secret_bindings(name, "yubiotp-secret");
            let Some(sealed) = self.d.keystore.seal_bound(
                &clear,
                "yubiotp-secret",
                "cell",
                bindings.first().map(String::as_str),
            ) else {
                tracing::error!(
                    "{}credentials: the YubiKey OTP secret of {} could not \
                     be sealed, so it was NOT written.",
                    tag(codes::STS_YUBIOTP_0009),
                    name
                );
                return errors(
                    codes::STS_YUBIOTP_0009,
                    "The YubiKey secret could not be encrypted, so it was \
                     not stored."
                        .to_string(),
                );
            };
            out["secret"] = json!(sealed);
        } else {
            out["secret"] = json!(clear);
        }
        out["sealed"] = json!(persists);
        match directory.write_yubi(name, Some(&out.to_string())) {
            Err(e) => {
                tracing::error!(
                    "{}credentials: writing the YubiKey OTP credential of {} \
                     threw: {}",
                    tag(codes::STS_YUBIOTP_0010),
                    name,
                    e
                );
                errors(
                    codes::STS_YUBIOTP_0010,
                    "The credential store refused the write.".to_string(),
                )
            }
            Ok(false) => errors(
                codes::STS_YUBIOTP_0010,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory."
                ),
            ),
            Ok(true) => Verdict::of(json!({ "ok": true })),
        }
    }

    /// `beginYubiEnrolment(username)`: a slot minted to program. The line
    /// that programs it is answered once and never logged.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn begin_yubi_enrolment(&self, username: &str) -> Verdict {
        let name = trimmed(username);
        if self.d.directory.is_none() {
            return errors(
                codes::STS_YUBIOTP_0011,
                "No credential store is installed, so a YubiKey OTP cannot \
                 be enrolled."
                    .to_string(),
            );
        }
        if !self.yubi.offered() {
            return errors(
                codes::STS_YUBIOTP_0007,
                "YubiKey OTP enrolment is turned off (yubiotp.offered, or \
                 the authentication policy)."
                    .to_string(),
            );
        }
        if name.is_empty() || js::has_control(&name) {
            return errors(
                codes::STS_YUBIOTP_0006,
                "There is no person to enrol a YubiKey OTP for.".to_string(),
            );
        }
        if !self.d.env.predicate("autoCreates") && !self.entry_exists(&name) {
            return errors(
                codes::STS_YUBIOTP_0006,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory."
                ),
            );
        }
        let minted = self.yubi.generate();
        let expires = self.now() + self.totp.settings().enrolment_ttl_ms;
        self.hold_pending(
            "yubi",
            &name,
            json!({ "kind": "yubi", "k": minted.key, "p": minted.private_id,
                    "publicId": minted.public_id, "ykman": minted.ykman,
                    "expires": js::num(expires) }),
        );
        tracing::info!(
            "credentials: a YubiKey OTP enrolment was started for {}. \
             Nothing is stored until an OTP confirms it.",
            name
        );
        Verdict::of(json!({ "ok": true, "username": name,
            "publicId": minted.public_id, "ykman": minted.ykman,
            "expiresAt": js::num(expires) }))
    }

    /// `pendingYubiFor(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pending_yubi_for(&self, username: &str) -> Option<Json> {
        self.pending_code("yubi", username)
    }

    /// `abandonYubiEnrolment(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn abandon_yubi_enrolment(&self, username: &str) {
        self.abandon_code("yubi", username);
    }

    /// `yubiAdvance()`: a composite spent, or the refusal.
    async fn yubi_advance(
        &self,
        name: &str,
        id: &str,
        composite: i64,
    ) -> Result<(), Verdict> {
        match self.raise(YUBI_COUNTER_SCOPE, id, composite).await {
            Advance::Ok => Ok(()),
            Advance::Behind(highest) => {
                tracing::warn!(
                    "credentials: a YubiKey OTP for {} was REFUSED: composite \
                     {} is not above {}.",
                    name,
                    composite,
                    highest
                );
                Err(refused(
                    codes::STS_YUBIOTP_0004,
                    "replay",
                    "That one-time password has already been used. Touch the \
                     key again."
                        .to_string(),
                ))
            }
            Advance::Unproved(why) => {
                tracing::error!(
                    "{}credentials: a YubiKey OTP for {} matched and could \
                     not be proved unspent ({}).",
                    tag(codes::STS_YUBIOTP_0005),
                    name,
                    why
                );
                Err(refused(
                    codes::STS_YUBIOTP_0005,
                    "store",
                    "That one-time password could not be checked just now. \
                     Touch the key again in a moment."
                        .to_string(),
                ))
            }
        }
    }

    /// `confirmYubiEnrolment(username, otp)`: the first OTP proves the key
    /// holds the secret; its counters are spent before the record is kept.
    #[tracing::instrument(level = "debug", skip(self, otp))]
    pub async fn confirm_yubi_enrolment(
        &self,
        username: &str,
        otp: &str,
    ) -> Verdict {
        let name = trimmed(username);
        let Some(held) = self.pending_yubi_for(&name) else {
            return coded(
                codes::STS_YUBIOTP_0008,
                json!({ "ok": false, "reason": "expired", "errors":
                    ["That enrolment has expired. Start again."] }),
            );
        };
        let opened = YubiOtp::open(&held, otp);
        if !opened.ok() {
            return as_errors(opened, codes::STS_YUBIOTP_0003);
        }
        let fields = &opened.value["fields"];
        let id = format!("yubi-{}", self.random_id());
        let composite = js::number(&fields["composite"]) as i64;
        if let Err(no) = self.yubi_advance(&name, &id, composite).await {
            return no;
        }
        let public_id = text(&held, "publicId");
        let now = js::num(self.now());
        let kept = self.keep_yubi(
            &name,
            &json!({ "id": id, "publicId": public_id, "k": held["k"],
                "p": held["p"], "use": fields["use"],
                "session": fields["session"], "composite": composite,
                "enrolledAt": now, "lastUsedAt": now, "source": "enrolled",
                "serial": "", "token": "" }),
        );
        if !kept.ok() {
            return kept;
        }
        self.abandon_yubi_enrolment(&name);
        tracing::info!(
            "credentials: {} enrolled a YubiKey OTP as a second factor.",
            name
        );
        Verdict::of(json!({ "ok": true, "username": name, "kind": "yubiotp",
                            "id": id, "publicId": public_id }))
    }

    /// `installImportedYubi()`: an inventoried key as the person's
    /// credential, its OTP checked by the caller and spent here before the
    /// entry is written. `secret` is `{ k, p, publicId }`.
    #[tracing::instrument(level = "debug", skip(self, secret, fields))]
    pub async fn install_imported_yubi(
        &self,
        username: &str,
        serial: &str,
        secret: &Json,
        fields: &Json,
    ) -> Verdict {
        let name = trimmed(username);
        let id = format!("yubi:{serial}");
        let composite = js::number(&fields["composite"]) as i64;
        if let Err(no) = self.yubi_advance(&name, &id, composite).await {
            return as_errors(no, codes::STS_YUBIOTP_0005);
        }
        let public_id = text(secret, "publicId");
        let now = js::num(self.now());
        let record = json!({ "id": id, "publicId": public_id,
            "k": secret["k"], "p": secret["p"], "use": fields["use"],
            "session": fields["session"], "composite": composite,
            "enrolledAt": now, "lastUsedAt": now, "source": "csv-import",
            "serial": serial, "token": id });
        let kept = self.keep_yubi(&name, &record);
        if kept.ok() {
            Verdict::of(json!({ "ok": true, "id": id, "username": name }))
        } else {
            kept
        }
    }

    /// The public identity indexed, then the record written in place of the
    /// one before it.
    fn keep_yubi(&self, name: &str, record: &Json) -> Verdict {
        let (public_id, id) = (text(record, "publicId"), text(record, "id"));
        let indexed = self.index_public_id(
            &public_id,
            json!({ "username": name, "credentialId": id,
                    "serial": text(record, "serial") }),
        );
        if !indexed.ok() {
            return indexed;
        }
        let prior = self.yubi_status_of(name);
        let written = self.write_yubi_record(name, record);
        if !written.ok() {
            self.drop_public_id(&public_id, &id);
            return written;
        }
        if let Some(prior) = prior {
            let old = text(&prior, "publicId");
            if !old.is_empty() && old != public_id {
                self.drop_public_id(&old, &text(&prior, "id"));
            }
        }
        written
    }

    /// `removeYubiOtp(username, { onlySerial })`: nothing held is nothing
    /// to do.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_yubi_otp(
        &self,
        username: &str,
        only_serial: Option<&str>,
    ) -> Verdict {
        let name = trimmed(username);
        self.abandon_yubi_enrolment(&name);
        let done = || Verdict::of(json!({ "ok": true, "username": name }));
        let held = self.yubi_status_of(&name);
        let (Some(held), Some(directory)) = (held, &self.d.directory) else {
            return done();
        };
        if only_serial
            .is_some_and(|s| !s.is_empty() && text(&held, "serial") != s)
        {
            return done();
        }
        if let Err(e) = directory.write_yubi(&name, None) {
            tracing::error!(
                "{}credentials: removing the YubiKey OTP credential of {} \
                 threw: {}",
                tag(codes::STS_YUBIOTP_0010),
                name,
                e
            );
            return errors(
                codes::STS_YUBIOTP_0010,
                "The credential store refused the write.".to_string(),
            );
        }
        let (public_id, id) = (text(&held, "publicId"), text(&held, "id"));
        if !public_id.is_empty() {
            self.drop_public_id(&public_id, &id);
        }
        tracing::info!(
            "credentials: the YubiKey OTP credential of {} was removed.",
            name
        );
        Verdict::of(json!({ "ok": true, "username": name,
                            "publicId": public_id, "id": id }))
    }

    /// `verifyYubiOtpAsync(username, otp)`: opened, and its counters spent.
    #[tracing::instrument(level = "debug", skip(self, otp))]
    pub async fn verify_yubi_otp(&self, username: &str, otp: &str) -> Verdict {
        let name = trimmed(username);
        let none = || {
            refused(
                codes::STS_YUBIOTP_0006,
                "none",
                format!("No YubiKey OTP is enrolled for {name}."),
            )
        };
        let Some(mut record) = self.yubi_of(&name) else {
            return none();
        };
        if is_unusable(&record) {
            tracing::error!(
                "{}credentials: {} holds a YubiKey OTP this process cannot \
                 read ({}).",
                tag(codes::STS_YUBIOTP_0002),
                name,
                text(&record, "why")
            );
            return refused(
                codes::STS_YUBIOTP_0002,
                "unusable",
                "Your YubiKey OTP cannot be read by this service, so it \
                 cannot be checked. An administrator has to clear it."
                    .to_string(),
            );
        }
        let opened = YubiOtp::open(&record, otp);
        if !opened.ok() {
            return opened;
        }
        let fields = &opened.value["fields"];
        let id = text(&record, "id");
        let composite = js::number(&fields["composite"]) as i64;
        if let Err(no) = self.yubi_advance(&name, &id, composite).await {
            return no;
        }
        if !self.still_holds(&name, "yubiotp", &id) {
            return none();
        }
        for key in ["use", "session", "composite"] {
            record[key] = fields[key].clone();
        }
        record["lastUsedAt"] = js::num(self.now());
        if !self.write_yubi_record(&name, &record).ok() {
            tracing::error!(
                "{}credentials: the YubiKey OTP counter of {} was spent in \
                 the store and could not be written to the entry.",
                tag(codes::STS_YUBIOTP_0010),
                name
            );
        }
        Verdict::of(json!({ "ok": true, "kind": "yubiotp",
            "hardware": false, "use": fields["use"],
            "session": fields["session"], "composite": composite }))
    }

    /// `yubiPasswordSplit(username, password)`: an LDAP simple bind's
    /// credential as the password and the OTP typed after it, where it ends
    /// in one under the public identity this person holds. Anything else is
    /// left whole.
    #[tracing::instrument(level = "debug", skip(self, password))]
    pub fn yubi_password_split(
        &self,
        username: &str,
        password: &str,
    ) -> Option<(String, String)> {
        let held = self.yubi_status_of(username)?;
        let public_id = text(&held, "publicId").to_lowercase();
        let otp_len = public_id.len() + crate::yubiotp::CIPHER_CHARS;
        if public_id.is_empty() || password.len() <= otp_len {
            return None;
        }
        let (first, otp) =
            password.split_at_checked(password.len() - otp_len)?;
        let otp = otp.to_lowercase();
        (otp.starts_with(&public_id) && YubiOtp::looks_like(&otp))
            .then(|| (first.to_string(), otp))
    }

    // -----------------------------------------------------------------------
    // The one door.
    // -----------------------------------------------------------------------

    /// `verifyTotpAsync(username, code)`: "a one-time code" at every door
    /// that takes one, by what the person holds. A code shaped as a YubiKey
    /// OTP goes to the key alone, where one is held. Otherwise the
    /// authenticator app is asked first, and the HOTP token only where the
    /// app says "not this one": a REPLAY of the app's code is answered as a
    /// replay, because trying a second secret would only widen the guess.
    #[tracing::instrument(level = "debug", skip(self, code))]
    pub async fn verify_one_time_code(
        &self,
        username: &str,
        code: &Json,
    ) -> Result<Verdict, String> {
        let name = trimmed(username);
        let app_held = || self.totp_of(&name).is_some();
        let token_held = || self.hotp_status_of(&name).is_some();
        if self.yubi_status_of(&name).is_some() {
            let typed = js::string_or_empty(Some(code));
            if YubiOtp::looks_like(&typed) {
                return Ok(self.verify_yubi_otp(&name, &typed).await);
            }
            if !app_held() && !token_held() {
                return Ok(refused(
                    codes::STS_YUBIOTP_0001,
                    "shape",
                    SHAPE.to_string(),
                ));
            }
        }
        if !token_held() {
            return self.verify_totp_counted(&name, code).await;
        }
        if !app_held() {
            return self.verify_hotp(&name, code).await;
        }
        let not_this_one =
            |v: &Verdict| matches!(v.reason(), "mismatch" | "shape");
        let app = self.verify_totp_counted(&name, code).await?;
        if app.ok() || !not_this_one(&app) {
            return Ok(app);
        }
        let token = self.verify_hotp(&name, code).await?;
        Ok(if token.ok() || !not_this_one(&token) {
            token
        } else {
            app
        })
    }
}

fn without_secret(mut record: Json) -> Json {
    if let Some(o) = record.as_object_mut() {
        o.shift_remove("secret");
    }
    record
}
