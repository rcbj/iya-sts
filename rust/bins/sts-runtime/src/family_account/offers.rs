// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE PORTAL OFFERS ONE PERSON (`portal/portal_offers.ts`, #2446):
//! the pages, tabs and cards, by the realm's switches, the administrator's
//! page switches and what the person already holds. A page that shows a
//! credential somebody holds stays while they hold it, switched off or not.

use serde_json::{json, Map, Value as Json};

use super::Account;

/// The page column's sections (`PortalKit.NAV`), Your account apart: that
/// one is always drawn.
const OWNED: &str = "owned";
const SHARING: &str = "sharing";
const SIGN_IN: &str = "signIn";

/// What the person holds.
struct Held {
    passkey: bool,
    hotp: bool,
    yubiotp: bool,
    app_password: bool,
}

impl Account {
    fn held(&self, name: &str) -> Held {
        let credentials = &self.shared.deps.credentials;
        // A hardware token, a PIV card, an OpenPGP key and a self-issued
        // identifier are registers this runtime has not: nobody holds one.
        let passwords = credentials.app_passwords_of(name);
        Held {
            passkey: !credentials.keys_of(name).is_empty(),
            hotp: credentials.hotp_of(name).is_some(),
            yubiotp: credentials.yubi_status_of(name).is_some(),
            app_password: passwords["passwords"]
                .as_array()
                .is_some_and(|l| !l.is_empty()),
        }
    }

    // `PortalOffers.on()`: a setting that is not `false`.
    fn on(&self, key: &str) -> bool {
        !self.off(key)
    }

    // `PortalOffers.truthy()` and `isTrue()`.
    fn is(&self, key: &str) -> bool {
        let value = self.shared.deps.settings.value_of(key);
        value.as_bool()
    }

    fn page(&self, section: &str, key: &str, offered: bool) -> bool {
        offered
            && (section.is_empty()
                || self.on(&format!("portalPages.section.{section}")))
            && self.on(&format!("portalPages.{key}"))
    }

    fn mechanism(&self, id: &str) -> bool {
        let facts = &self.shared.deps.signin.facts;
        ["primary", "second-factor"]
            .iter()
            .any(|role| facts.authn_allows(id, role))
    }

    /// `PortalOffers.forPerson()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn offers_of(&self, name: &str) -> Json {
        let deps = &self.shared.deps;
        let held = self.held(name);
        let passkey = self.on("webauthn.enabled");
        let hotp = deps.credentials.hotp().offered();
        let yubiotp = deps.credentials.yubiotp().offered();
        let mail = self.mails();
        let openpgp = self.on("openpgp.offered");
        let gnap = self.on("gnap.enabled");
        let ciba = self.is("oauth2.ciba");
        let authzen = self.on("authzen.enabled")
            && self.on("xacml.enabled")
            && self.on("authzen.accessRequests");
        let uma = self.is("uma.enabled");
        let wallet = self.on("oid4vci.enabled");
        let piv = self.on("piv.offered");
        let tabs = json!({
            "hardware": self.on("hardwareTokens.offered"),
            "oath": hotp || held.hotp,
            "yubiotp": yubiotp || held.yubiotp,
            "piv": piv,
            "ssh": self.on("pki.sshUserCaOffered"),
            "openpgp": openpgp || mail,
        });
        let any_tab = tabs
            .as_object()
            .is_some_and(|t| t.values().any(|v| v == &json!(true)));
        let rows: &[(&str, &str, bool)] = &[
            ("", "overview", true),
            ("", "applications", true),
            ("", "signals", self.on("ssf.enabled")),
            ("", "signIns", self.on("risk.assessSignIns")),
            ("", "consents", true),
            ("", "gnap", gnap),
            ("", "email", true),
            ("", "pseudonyms", true),
            ("", "claimLanguages", true),
            ("", "selfService", self.is("selfService.enabled")),
            (OWNED, "ownedRoles", true),
            (OWNED, "ownedGroups", true),
            (OWNED, "ownedServiceAccounts", true),
            (OWNED, "ownedApplications", true),
            (SHARING, "shared", uma),
            (SHARING, "sharedWithMe", uma),
            (SIGN_IN, "password", true),
            (SIGN_IN, "keys", passkey || held.passkey),
            (SIGN_IN, "tokensAndKeys", any_tab),
            (SIGN_IN, "mfa", true),
            (SIGN_IN, "signingKey", true),
            (SIGN_IN, "certificates", true),
            (
                SIGN_IN,
                "appPasswords",
                self.on("appPasswords.enabled") || held.app_password,
            ),
            (SIGN_IN, "kerberos", self.on("krb5.enabled")),
            (SIGN_IN, "delegate", self.on("delegation.enabled")),
            (
                SIGN_IN,
                "selfIssued",
                self.is("oid4vp.signInSelfIssued")
                    || self.is("did.personPublishing"),
            ),
            (SIGN_IN, "wallet", wallet),
            (SIGN_IN, "devices", true),
            (SIGN_IN, "ciba", ciba || gnap),
            (SIGN_IN, "accessRequests", authzen),
            (
                SIGN_IN,
                "accessRequest",
                authzen && self.is("authzen.accessRequestForm"),
            ),
            (SIGN_IN, "device", self.is("oauth2.deviceAuthorization")),
            // The register of claims providers is not ported, and one with
            // no provider in it hides the page.
            (SIGN_IN, "claimSources", false),
            (SIGN_IN, "connectedAccounts", self.is("federation.enabled")),
        ];
        let pages: Map<String, Json> = rows
            .iter()
            .map(|(section, key, offered)| {
                let shown = self.page(section, key, *offered);
                (key.to_string(), json!(shown))
            })
            .collect();
        let facts = &deps.signin.facts;
        let emails = ["second-factor", "primary"].iter().any(|role| {
            facts.authn_active("emailCode", role)
                || facts.authn_active("emailLink", role)
        });
        let scep = self.on("scep.enabled")
            && deps.mode.predicate("answersScep") == Some(true);
        let cards = json!({
            "deviceBound": self.is("authn.deviceBoundSessions"),
            "risc": self.on("risc.enabled"),
            "caep": self.on("caep.enabled"),
            "alfa": uma && self.on("xacml.enabled")
                && self.is("uma.ownerAlfaEditing"),
            "acme": self.on("acme.enabled"),
            "est": self.on("est.enabled"),
            "scep": scep,
            "ciba": ciba,
            "gnap": gnap,
            "rememberBrowser": self.on("devices.browserDevices"),
            "photoUpload": self.is("profilePhoto.selfService"),
            "passkeyEnrol": passkey && (self.mechanism("passkey")
                || self.mechanism("securityKey")),
            "totpEnrol": self.mechanism("totp"),
            "recoveryEnrol": self.mechanism("recoveryCode"),
            "hotp": hotp || held.hotp,
            "yubiotpEnrol": yubiotp,
            "emailFactor": emails,
            "appPasswordCreate": self.on("appPasswords.enabled"),
            "signingKeyGenerate": self.on("pki.personSelfService"),
            "smime": mail,
            "openpgpEnrol": openpgp,
            "pivEnrol": piv,
        });
        json!({ "pages": pages, "tabs": tabs, "cards": cards })
    }

    /// `Mail.available()`: `default` is capture in development and off in
    /// product, and capture works nowhere else.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn mails(&self) -> bool {
        let deps = &self.shared.deps;
        let captures = deps.mode.predicate("capturesMail").unwrap_or(false);
        match deps.settings.value_of("mail.transport").as_str() {
            "" | "default" | "capture" => captures,
            other => other != "off",
        }
    }
}
