// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON MAY DO WITH THEIR OWN ACCOUNT, and what they may say of
//! themselves (`common/registration_policy.ts`): the `selfService.*`
//! switches and the names a person's own profile may carry. No I/O.

use sts_core::settings::Settings;

const HARD_ATTRIBUTES: [&str; 10] = [
    "roles",
    "groups",
    "admin",
    "roster",
    "memberof",
    "userpassword",
    "objectclass",
    "entryuuid",
    "federationlink",
    "pwdaccountlockedtime",
];
/// What a person may say of themselves, in the spelling it is kept in.
const SELF_ASSERTED: [&str; 16] = [
    "givenName",
    "sn",
    "cn",
    "displayName",
    "middleName",
    "mail",
    "telephoneNumber",
    "mobile",
    "preferredLanguage",
    "timeZone",
    "street",
    "l",
    "st",
    "postalCode",
    "c",
    "postalAddress",
];

/// The `selfService.*` switches.
#[derive(Debug, Clone, Default)]
pub struct Switches {
    pub enabled: bool,
    pub linking: bool,
    pub marketing: bool,
    pub profile: bool,
    pub factors: bool,
    pub deletion: bool,
    pub sessions: bool,
}

/// What a signed-in person does with their own account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnAct {
    Profile,
    ListFactors,
    DropFactor,
    Link,
    Unlink,
    /// The switch of a provider's removal besides [`OwnAct::Unlink`].
    DropLink,
    Delete,
    WithdrawMarketing,
    AcceptMarketing,
    Export,
    ListSessions,
    EndSession,
}

impl OwnAct {
    /// Its name in an audit row.
    // A hot path, a name: no span.
    pub fn as_str(self) -> &'static str {
        match self {
            OwnAct::Profile => "updateRegistrationProfile",
            OwnAct::ListFactors => "listMechanisms",
            OwnAct::DropFactor => "removeMechanism",
            OwnAct::Link => "linkStart",
            OwnAct::Unlink => "unlink",
            OwnAct::DropLink => "removeFederationMechanism",
            OwnAct::Delete => "requestDeletion",
            OwnAct::WithdrawMarketing => "withdrawMarketing",
            OwnAct::AcceptMarketing => "acceptMarketing",
            OwnAct::Export => "export",
            OwnAct::ListSessions => "listSessions",
            OwnAct::EndSession => "endSession",
        }
    }
}

impl Switches {
    /// `switches()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(settings: &Settings) -> Switches {
        let on = |name: &str| {
            settings.value_of(&format!("selfService.{name}")).as_bool()
        };
        Switches {
            enabled: on("enabled"),
            linking: on("identityLinking"),
            marketing: on("marketingConsent"),
            profile: on("profileManagement"),
            factors: on("authenticationManagement"),
            deletion: on("accountDeletion"),
            sessions: on("sessionManagement"),
        }
    }

    /// `allowed(switches, operation)` of what a signed-in person does with
    /// their own account.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn lets(&self, own: OwnAct) -> bool {
        self.enabled
            && match own {
                OwnAct::Export | OwnAct::WithdrawMarketing => true,
                OwnAct::AcceptMarketing => self.marketing,
                OwnAct::Link | OwnAct::Unlink => self.linking,
                OwnAct::DropLink => self.linking && self.factors,
                OwnAct::Profile => self.profile,
                OwnAct::ListFactors | OwnAct::DropFactor => self.factors,
                OwnAct::Delete => self.deletion,
                OwnAct::ListSessions | OwnAct::EndSession => self.sessions,
            }
    }
}

// ----- attributes ----------------------------------------------------------

/// `forbiddenKey(key)`: a member no registration may name.
#[tracing::instrument(level = "debug")]
pub fn is_forbidden(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    HARD_ATTRIBUTES.contains(&lower.as_str())
        || lower.starts_with("sts")
        || ["__proto__", "constructor", "prototype"].contains(&lower.as_str())
}

/// `canonicalName(name)`.
#[tracing::instrument(level = "debug")]
pub fn canonical(name: &str) -> Option<&'static str> {
    let name = name.trim();
    let mut all = SELF_ASSERTED.iter();
    all.find(|one| one.eq_ignore_ascii_case(name)).copied()
}

/// `creatableNames()`: what a registration may carry, of what an entry can
/// hold.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_creatable(name: &str) -> bool {
    !is_forbidden(name)
        && canonical(name).is_some()
        && crate::persona::creatable(name, &[]).is_some()
}

/// `selfEditableNames()`: what a person changes on their own entry, as the
/// directory spells it. An address is changed by the link that proves it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn self_editable() -> Vec<&'static str> {
    SELF_ASSERTED
        .iter()
        .copied()
        .filter(|one| !one.eq_ignore_ascii_case("mail") && is_creatable(one))
        .collect()
}
