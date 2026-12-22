// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH ACT ON AN ACCOUNT RAISES WHICH EVENT (`account_signals.ts`). A
//! door that changed a credential, a claim, a device or an account calls
//! one function here, and the answer is the event to raise, with whose it
//! is and why, and whether the holder is also mailed.
//!
//! Deciding is all this does: the caller raises it in the operation that
//! made the change, so that the two are kept or lost together (D17).

use serde_json::Value as Json;
use sts_credentials::js::{self, Object};

use crate::text::{field, set};

/// CAEP's `credential_type` for what this service holds; the ones CAEP has
/// no name for are this service's own URNs.
pub mod credential_type {
    pub const SECURITY_KEY: &str = "fido2-roaming";
    pub const PLATFORM_KEY: &str = "fido2-platform";
    pub const TOTP: &str = "app";
    pub const X509: &str = "x509";
    pub const EMAIL_OTP: &str = "urn:iya:sts:credential-type:email-otp";
    pub const HOTP: &str = "urn:iya:sts:credential-type:hotp-token";
    pub const YUBIOTP: &str = "urn:iya:sts:credential-type:yubikey-otp";
    pub const SELF_ISSUED_KEY: &str =
        "urn:iya:sts:credential-type:self-issued-key";
    pub const ACME_EAB_KEY: &str = "urn:iya:sts:credential-type:acme-eab-key";
    pub const HOBA_KEY: &str = "urn:iya:sts:credential-type:hoba-key";
    pub const KERBEROS_KEY: &str = "urn:iya:sts:credential-type:kerberos-key";
    pub const CLIENT_SECRET: &str = "urn:iya:sts:credential-type:client-secret";
    pub const JWK: &str = "urn:iya:sts:credential-type:jwk";
    pub const SPIFFE_REGISTRATION: &str =
        "urn:iya:sts:credential-type:spiffe-registration";
}

/// `keyCredentialType(record)`: of a WebAuthn credential.
#[tracing::instrument(level = "debug")]
pub fn key_credential_type(attachment: &str) -> &'static str {
    match attachment {
        "platform" => credential_type::PLATFORM_KEY,
        _ => credential_type::SECURITY_KEY,
    }
}

/// Which event of which family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// CAEP credential-change.
    CredentialChange,
    /// One of RISC's, by the notice's `act` ([`crate::risc`]).
    RiscAccountAct,
    /// CAEP, about a person's device.
    DeviceEvent,
    /// CAEP token-claims-change, about one person.
    ClaimsChange,
    /// The same, about everybody a change of the claims reaches.
    ClaimsFanOut,
    /// CAEP assurance-level-change.
    AssuranceChange,
}

impl Signal {
    /// The name Node's emitter of it has.
    // A lookup in a fixed table: a hot path, no span.
    pub fn emitter(self) -> &'static str {
        match self {
            Signal::CredentialChange => "emitCredentialChange",
            Signal::RiscAccountAct => "emitRiscAccountAct",
            Signal::DeviceEvent => "emitDeviceEvent",
            Signal::ClaimsChange => "emitClaimsChange",
            Signal::ClaimsFanOut => "claimsFanOut",
            Signal::AssuranceChange => "emitIdentityAssuranceChange",
        }
    }
}

/// The holder is mailed about it too.
#[derive(Clone, Debug, PartialEq)]
pub struct MailNotice {
    /// `mail_uses.fromAccountSignal(act, notice)`.
    pub act: &'static str,
    pub notice: Object,
}

/// What an act raises.
#[derive(Clone, Debug, PartialEq)]
pub struct Raised {
    pub signal: Signal,
    pub notice: Object,
    pub mail: Option<MailNotice>,
}

fn raise(signal: Signal, notice: Object) -> Raised {
    Raised {
        signal,
        notice,
        mail: None,
    }
}

fn risc(notice: &Object, act: &'static str) -> Raised {
    let mut out = notice.clone();
    set(&mut out, "act", act);
    raise(Signal::RiscAccountAct, out)
}

fn mailed(mut raised: Raised, act: &'static str, notice: &Object) -> Raised {
    raised.mail = Some(MailNotice {
        act,
        notice: notice.clone(),
    });
    raised
}

/// `notPersonal(notice)`: about an application or a workload, whom nobody
/// can mail.
#[tracing::instrument(level = "debug", skip_all)]
pub fn not_personal(notice: &Object) -> bool {
    js::truthy_opt(notice.get("application"))
        || js::truthy_opt(notice.get("workload"))
}

/// `credentialChanged(change)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn credential_changed(change: &Object) -> Raised {
    let out = raise(Signal::CredentialChange, change.clone());
    if not_personal(change) {
        return out;
    }
    mailed(out, "credentialChanged", change)
}

/// A certificate, as an event names it (`certificateIdentifiers()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateNames {
    /// RFC 4514.
    pub issuer: String,
    /// Lowercase hexadecimal, with no leading zero byte.
    pub serial: String,
    pub subject: String,
}

/// `certificateChanged(change)`: a credential-change of type x509. `read`
/// is what the certificate itself says, all '' where there is none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_changed(change: &Object, read: &CertificateNames) -> Raised {
    let mut notice = change.clone();
    set(&mut notice, "credentialType", credential_type::X509);
    for (name, own) in
        [("x509Issuer", &read.issuer), ("x509Serial", &read.serial)]
    {
        if !js::truthy_opt(change.get(name)) {
            set(&mut notice, name, own.as_str());
        }
    }
    notice.shift_remove("pem");
    credential_changed(&notice)
}

/// `credentialChangeRequired(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn credential_change_required(notice: &Object) -> Raised {
    risc(notice, "credentialChangeRequired")
}

/// `recoveryActivated(notice)`: mailed unless the door says it was.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recovery_activated(notice: &Object) -> Raised {
    let out = risc(notice, "recoveryActivated");
    if notice.get("mailNotice") == Some(&Json::Bool(false)) {
        return out;
    }
    mailed(out, "recoveryActivated", notice)
}

/// `credentialCompromised(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn credential_compromised(notice: &Object) -> Raised {
    let mut out = risc(notice, "credentialCompromise");
    let kind = js::string_or(notice.get("credentialType"), "password");
    let values = serde_json::json!({ "credential_type": kind });
    set(&mut out.notice, "values", values);
    if js::truthy_opt(notice.get("mailed")) || not_personal(notice) {
        return out;
    }
    mailed(out, "credentialCompromised", notice)
}

/// `optOutMoved(notice)`: the notice names its own act.
#[tracing::instrument(level = "debug", skip_all)]
pub fn opt_out_moved(notice: &Object) -> Raised {
    raise(Signal::RiscAccountAct, notice.clone())
}

/// `deviceEvent(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn device_event(notice: &Object) -> Raised {
    raise(Signal::DeviceEvent, notice.clone())
}

/// `sessionsRevoked(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sessions_revoked(notice: &Object) -> Raised {
    risc(notice, "sessionsRevoked")
}

/// `claimsChanged(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claims_changed(notice: &Object) -> Raised {
    raise(Signal::ClaimsChange, notice.clone())
}

/// `claimsFanOut(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claims_fan_out(notice: &Object) -> Raised {
    raise(Signal::ClaimsFanOut, notice.clone())
}

/// `assuranceChanged(notice)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn assurance_changed(notice: &Object) -> Raised {
    raise(Signal::AssuranceChange, notice.clone())
}

/// `applicationPurged(notice)`: an application is gone, and no person is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_purged(notice: &Object) -> Raised {
    let mut out = risc(notice, "purged");
    set(&mut out.notice, "username", "");
    set(&mut out.notice, "application", field(notice, "application"));
    out
}

/// `recoveryInformationChanged(notice)`: mailed where it says what changed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recovery_information_changed(notice: &Object) -> Raised {
    let out = risc(notice, "recoveryChanged");
    if !js::truthy_opt(notice.get("changeType")) {
        return out;
    }
    mailed(out, "recoveryInformationChanged", notice)
}
