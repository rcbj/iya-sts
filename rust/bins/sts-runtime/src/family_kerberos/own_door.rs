// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE PORTAL ASKS OF KERBEROS FOR THE PERSON WHO IS SIGNED IN:
//! `krb5_person_keys.ts`' `personKerberosState()` and `personKeytab()`.

use serde_json::{json, Value as Json};
use sts_core::realm as ambient;

use super::keys::{is_person_name, number, stamp_of};
use super::person_keys::{info_of, is_tombstone, Actor};
use super::service_keys::{etype_rows, Done};
use super::{on_pool, KerberosFamily};

impl KerberosFamily {
    /// `personKerberosState()`, as the portal's page shows it: the public
    /// half only, and no key is opened.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn own_state(&self, who: &str) -> Json {
        let ctx = self.principals.contexts.of(&ambient::current_id());
        let kdc = ctx.kerberos.active;
        let mut out = json!({
            "kdc": kdc, "person": false, "principal": "", "disabled": false,
            "productKdc": kdc && self.product_kdc(),
            "keys": null, "keytab": null,
        });
        if kdc && !who.is_empty() {
            let principal = format!("{who}@{}", ctx.kerberos.realm);
            out["principal"] = json!(principal);
        }
        if !is_person_name(who) {
            return out;
        }
        let Some(entry) = self.keys.person(who) else {
            return out;
        };
        out["person"] = json!(true);
        out["disabled"] = json!(entry.disabled);
        let info = info_of(&entry.info);
        if !kdc || !info.is_object() || is_tombstone(&info) {
            return out;
        }
        let names: Vec<Json> = etype_rows(&info["etypes"])
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| json!({ "name": one["name"] }))
            .collect();
        let hash = &entry.password_hash;
        out["keys"] = json!({
            "kvno": number(&info["kvno"]), "etypes": names,
            "current":
                !hash.is_empty() && info["stamp"] == json!(stamp_of(hash)),
        });
        if self.product_kdc() {
            out["keytab"] = self.export_state(&info);
        }
        out
    }

    // `keytabExportState()`. An export of before 1.2.0 left no mark, and no
    // record of the search for those is read here, so wherever the next
    // sign-in replaces the keys the person is told that one may expire.
    fn export_state(&self, info: &Json) -> Json {
        let current = number(&info["kvno"]);
        let replaced = self.info_below_count(info);
        let Some(exported) = number(&info["keytab"]["kvno"]) else {
            return match replaced && current.is_some() {
                true => json!({
                    "exportedKvno": null, "exportedAt": "",
                    "currentKvno": current, "status": "may-expire",
                }),
                false => Json::Null,
            };
        };
        let status = match (current, replaced) {
            (Some(now), _) if exported < now => "out-of-date",
            (_, true) => "will-expire",
            (_, false) => "current",
        };
        json!({
            "exportedKvno": exported,
            "exportedAt": info["keytab"]["exportedAt"].as_str().unwrap_or(""),
            "currentKvno": current, "status": status,
        })
    }

    /// `personKeytab()` for the person themself, from the password that was
    /// just checked. `Err` says that it could not be worked on.
    #[tracing::instrument(level = "debug", skip(self, password))]
    pub(crate) async fn own_keytab(
        &self,
        who: &str,
        password: &str,
    ) -> Result<Done, String> {
        let family = self.itself.upgrade().ok_or("the service is stopping")?;
        let (who, password) = (who.to_string(), password.to_string());
        let work = async move {
            let by = Actor {
                name: who.clone(),
                via: "portal".into(),
            };
            family.person_keytab(&who, &password, &by)
        };
        let crypto = &self.shared.deps.threads.crypto;
        on_pool(crypto, ambient::run(ambient::current(), work)).await
    }
}
