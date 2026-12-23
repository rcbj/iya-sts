// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S CREDENTIALS AS A FILE CARRIES THEM (`ldap/person_ldif.ts`):
//! a record sealed under this process's key opened on the way out, since a
//! file sealed under it opens nowhere else, and sealed again on the way in.
//! A password travels as the hash it is stored as, and as nothing else.
//!
//! Every record with a sealed member is opened, the counter-based token's
//! and the YubiKey's as the authenticator app's.

use serde_json::Value as Json;

use super::Credentials;
use crate::backup_codes::BackupCodes;
use crate::js;

/// What of a person signs them in, by the directory's lower-cased name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Portable {
    pub lower: &'static str,
    /// As LDIF spells it.
    pub name: &'static str,
    pub kind: &'static str,
    pub single: bool,
    /// The member that is sealed and the label it is sealed under.
    sealed: Option<(&'static str, &'static str)>,
}

const fn row(
    lower: &'static str,
    name: &'static str,
    kind: &'static str,
    single: bool,
    sealed: Option<(&'static str, &'static str)>,
) -> Portable {
    Portable {
        lower,
        name,
        kind,
        single,
        sealed,
    }
}

const TOTP: Option<(&str, &str)> = Some(("secret", "totp-secret"));
const HOTP: Option<(&str, &str)> = Some(("secret", "hotp-secret"));
const YUBI: Option<(&str, &str)> = Some(("secret", "yubiotp-secret"));
const CODES: Option<(&str, &str)> = Some(("vault", "recovery-codes"));

/// `CREDENTIALS`.
pub const PORTABLE: [Portable; 13] = [
    row("userpassword", "userPassword", "password", true, None),
    row("ststotpcredential", "stsTotpCredential", "totp", true, TOTP),
    row("stshotpcredential", "stsHotpCredential", "hotp", true, HOTP),
    row(
        "stsyubiotpcredential",
        "stsYubiOtpCredential",
        "yubiotp",
        true,
        YUBI,
    ),
    row(
        "stswebauthncredential",
        "stsWebauthnCredential",
        "passkey",
        false,
        None,
    ),
    row(
        "stswebauthnuserhandle",
        "stsWebauthnUserHandle",
        "passkey",
        true,
        None,
    ),
    row(
        "stswebauthnpqcuserhandle",
        "stsWebauthnPqcUserHandle",
        "passkey",
        true,
        None,
    ),
    row(
        "stsbackupcodes",
        "stsBackupCodes",
        "recovery-codes",
        true,
        CODES,
    ),
    row(
        "stsapppassword",
        "stsAppPassword",
        "app-passwords",
        true,
        None,
    ),
    row(
        "usercertificate;binary",
        "userCertificate;binary",
        "certificate",
        false,
        None,
    ),
    row(
        "usercertificate",
        "userCertificate;binary",
        "certificate",
        false,
        None,
    ),
    row("hobapublickey", "hobaPublicKey", "hoba", false, None),
    row(
        "stscibausercode",
        "stsCibaUserCode",
        "ciba-user-code",
        true,
        None,
    ),
];

// Asked for every attribute of an entry, so it carries no span: a hot path.
/// The credential an attribute holds, by its lower-cased name.
pub fn portable(lower: &str) -> Option<&'static Portable> {
    PORTABLE.iter().find(|one| one.lower == lower)
}

fn record(value: &str) -> Option<Json> {
    serde_json::from_str::<Json>(value)
        .ok()
        .filter(Json::is_object)
}

impl Credentials {
    /// `openedValues()`: a stored credential's values with nothing sealed
    /// left in them, or none where one will not open.
    #[tracing::instrument(level = "debug", skip(self, values))]
    pub fn opened_for_export(
        &self,
        username: &str,
        row: &Portable,
        values: Vec<String>,
    ) -> Option<Vec<String>> {
        let Some((member, label)) = row.sealed else {
            return Some(values);
        };
        let mut out = Vec::new();
        for value in values {
            // Not a record this service wrote goes out as it is, and an
            // import refuses it by name.
            let held = record(&value)
                .filter(|held| js::truthy_opt(held.get("sealed")));
            let Some(mut held) = held else {
                out.push(value);
                continue;
            };
            let opened = self
                .d
                .keystore
                .open_bound(
                    &js::string_or_empty(held.get(member)),
                    label,
                    &self.secret_bindings(username, label),
                )
                .filter(|text| !text.is_empty())?;
            held[member] = Json::String(opened);
            held["sealed"] = Json::Bool(false);
            out.push(held.to_string());
        }
        Some(out)
    }

    /// `storedCredentials()`'s half that is about the value alone: one
    /// attribute's values in the form this service stores, or the sentence
    /// that says why not.
    #[tracing::instrument(level = "debug", skip(self, values))]
    pub fn stored_from_export(
        &self,
        row: &Portable,
        values: Vec<String>,
    ) -> Result<Vec<String>, String> {
        let name = row.name;
        if row.single && values.len() > 1 {
            return Err(format!(
                "{name} holds one value, and the file gives {}.",
                values.len()
            ));
        }
        let first = values.first().map(String::as_str).unwrap_or_default();
        match row.kind {
            "password" | "ciba-user-code"
                if !sts_crypto::secrets::is_hashed_secret(first) =>
            {
                Err(format!(
                    "{name} is not a hash this service writes. An import \
                     takes a password only as its stored hash; set a clear \
                     one with set-password after the import, where the \
                     password policy applies."
                ))
            }
            "totp" | "hotp" | "yubiotp" => {
                let what = match row.kind {
                    "totp" => "an authenticator record",
                    "hotp" => "a one-time code token's record",
                    _ => "a YubiKey's record",
                };
                let held = record(first)
                    .filter(|held| !js::truthy_opt(held.get("sealed")))
                    .filter(|held| {
                        held["secret"].as_str().is_some_and(|s| !s.is_empty())
                    })
                    .ok_or_else(|| {
                        format!(
                            "{name} is not {what} with its secret in the \
                             clear, as an export writes it."
                        )
                    })?;
                self.sealed_again(row, held, self.d.keystore.persists())
            }
            "recovery-codes" => {
                let held = record(first)
                    .filter(|held| !js::truthy_opt(held.get("sealed")));
                let list = held.as_ref().and_then(|held| {
                    let vault = js::string_or_empty(held.get("vault"));
                    serde_json::from_str::<Vec<Json>>(&vault).ok()
                });
                let (Some(held), Some(list)) = (held, list) else {
                    return Err(format!(
                        "{name} is not a recovery-code record with its \
                         codes in the clear, as an export writes it."
                    ));
                };
                // A set of codes, not hashes, is sealed wherever the key
                // persists.
                let legacy = list.iter().any(|one| {
                    let hash = js::string_or_empty(one.get("hash"));
                    !hash.is_empty() && !BackupCodes::is_hash(&hash)
                });
                let seal = legacy && self.d.keystore.persists();
                self.sealed_again(row, held, seal)
            }
            "passkey" if row.lower == "stswebauthncredential" => {
                Self::records(row, values)
            }
            "app-passwords" => Self::records(row, values),
            _ => Ok(values),
        }
    }

    fn records(
        row: &Portable,
        values: Vec<String>,
    ) -> Result<Vec<String>, String> {
        if values.iter().all(|one| record(one).is_some()) {
            return Ok(values);
        }
        Err(format!(
            "{} holds a value that is not the JSON record this service \
             writes.",
            row.name
        ))
    }

    // Sealed bound to nobody, since the person is not there yet; every
    // reader opens such a value, and the next write binds it.
    fn sealed_again(
        &self,
        row: &Portable,
        mut held: Json,
        seal: bool,
    ) -> Result<Vec<String>, String> {
        if let (true, Some((member, label))) = (seal, row.sealed) {
            let clear = js::string_or_empty(held.get(member));
            let sealed = self
                .d
                .keystore
                .seal(&clear, label, "cell")
                .filter(|text| !text.is_empty())
                .ok_or_else(|| {
                    format!(
                        "{}'s secret could not be sealed under this \
                         process's key-encryption key.",
                        row.name
                    )
                })?;
            held[member] = Json::String(sealed);
        }
        held["sealed"] = Json::Bool(seal);
        Ok(vec![held.to_string()])
    }
}
