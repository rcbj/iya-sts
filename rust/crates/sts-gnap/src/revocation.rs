// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! How a grant and its tokens end when somebody or something behind them
//! does (`gnap/gnap_revocation.ts`): the resource owner's account, the
//! client's entry or its key, or a device.

use std::collections::BTreeMap;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use crate::application::Application;
use crate::grants::{Ending, Grants};
use crate::js;
use crate::keys;
use crate::service::{Service, TokenMint};
use crate::store::{list, Grant, FINALIZED};

/// Why a grant or a token can no longer be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Problem {
    pub code: ErrorCode,
    pub why: &'static str,
}

fn gone(why: &'static str) -> Option<Problem> {
    Some(Problem {
        code: codes::STS_GNAP_0731,
        why,
    })
}

/// `isLive()`: neither over, nor anything but issued.
#[tracing::instrument(level = "trace", skip_all)]
pub fn is_live(grant: &Json) -> bool {
    grant["state"] != FINALIZED || grant["finalization"]["reason"] == "issued"
}

impl<S: Service, M: TokenMint> Grants<'_, S, M> {
    /// `revokeTokens()`: every token of a grant that is not revoked yet.
    #[tracing::instrument(level = "debug", skip(self, grant))]
    pub fn revoke_tokens(&self, grant: &Json, why: &str) -> usize {
        let mut revoked = 0;
        for jti in list(&grant["tokens"]).iter().filter_map(Json::as_str) {
            let Some(mut record) = self.store.token(jti) else {
                continue;
            };
            if js::truthy(&record["revoked"]) {
                continue;
            }
            self.end_token(&mut record, why);
            self.store.drop_management(&mut record);
            self.store.save_token(&record);
            self.disown(&record, &format!("GNAP: {why}"));
            revoked += 1;
        }
        revoked
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn end_token(&self, record: &mut Json, why: &str) {
        record["revoked"] = json!(true);
        record["revokedAt"] = json!(self.service.now());
        record["revokedWhy"] = json!(why);
    }

    /// A JWT is on the realm's revocation register too.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn disown(&self, record: &Json, why: &str) {
        let format = js::or_empty(record.get("format"));
        if format.starts_with("jwt") {
            let jti = js::or_empty(record.get("jti"));
            self.service.revoke_jti(&jti, why, record["exp"].as_i64());
        }
    }

    /// `holderKeyOf()`: whose grant it is, as the registers find them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn holder_key_of(&self, grant: &Json) -> String {
        let owner = &grant["ro"];
        let Some(name) = owner["username"].as_str().filter(|n| !n.is_empty())
        else {
            return String::new();
        };
        let mut sub = js::or_empty(owner.get("sub"));
        if sub.is_empty() {
            sub = list(&grant["tokens"])
                .first()
                .and_then(|jti| self.store.token(jti.as_str()?))
                .map(|record| js::or_empty(record.get("sub")))
                .unwrap_or_default();
        }
        self.service.holder_key(name, &sub)
    }

    /// `grantsByKey()`: the live grants of each of these people.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grants_by_key(
        &self,
        keys: &[String],
    ) -> BTreeMap<String, Vec<Grant>> {
        let mut out: BTreeMap<String, Vec<Grant>> =
            keys.iter().map(|key| (key.clone(), Vec::new())).collect();
        for grant in self.store.grants() {
            if is_live(&grant) {
                if let Some(held) = out.get_mut(&self.holder_key_of(&grant)) {
                    held.push(grant);
                }
            }
        }
        out
    }

    /// `liveHeldGrants()`: the live grants that have a resource owner,
    /// newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn live_held_grants(&self) -> Vec<Grant> {
        let owned = |grant: &Grant| {
            grant["ro"]["username"]
                .as_str()
                .is_some_and(|name| !name.is_empty())
        };
        let mut held = self.store.grants();
        held.retain(|grant| is_live(grant) && owned(grant));
        held
    }

    /// `liveTokensOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn live_tokens_of(&self, grant: &Json) -> Vec<Json> {
        let now = self.service.now() as f64;
        list(&grant["tokens"])
            .iter()
            .filter_map(|jti| self.store.token(jti.as_str()?))
            .filter(|record| {
                let exp = js::number_or_zero(record.get("exp"));
                !js::truthy(&record["revoked"]) && (exp == 0.0 || exp > now)
            })
            .collect()
    }

    fn end_where(&self, how: &Ending, pick: impl Fn(&Grant) -> bool) -> usize {
        let mut ended = 0;
        for mut grant in self.store.grants() {
            if is_live(&grant) && pick(&grant) && self.end(&mut grant, how) {
                ended += 1;
            }
        }
        ended
    }

    /// `endForPerson()`: every live grant of the person a key finds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end_for_person(&self, key: &str, how: &Ending) -> usize {
        if key.is_empty() {
            return 0;
        }
        self.end_where(how, |grant| self.holder_key_of(grant) == key)
    }

    /// `endForClient()`: every live grant of a client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end_for_client(&self, identifier: &str, how: &Ending) -> usize {
        if identifier.is_empty() {
            return 0;
        }
        self.end_where(how, |grant| grant.client() == identifier)
    }

    /// `keyIdentityOf()`: what a stored key is found by, empty for one that
    /// cannot be read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn key_identity_of(&self, key: &Json) -> String {
        if let Some(reference) = key.as_str() {
            return if reference.is_empty() {
                String::new()
            } else {
                format!("ref:{reference}")
            };
        }
        keys::describe(key, None, self.service.certificate_rules())
            .map(|described| described.identity)
            .unwrap_or_default()
    }

    /// `grantKeyIdentities()`: the key a grant is bound to, and those it was
    /// bound to before a rotation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grant_key_identities(&self, grant: &Json) -> Vec<String> {
        let client = &grant["client"];
        let mut out: Vec<String> =
            list(&client["keyLineage"]).iter().map(js::string).collect();
        out.push(self.key_identity_of(&client["key"]));
        out.retain(|one| !one.is_empty());
        out
    }

    /// `entryKeyIdentities()`: the keys an application's entry names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn entry_key_identities(&self, app: &Application) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(key) = app
            .value("gnapKey")
            .and_then(|raw| serde_json::from_str::<Json>(&raw).ok())
        {
            out.push(self.key_identity_of(&key));
        }
        out.extend(app.value("gnapKeyIdentity"));
        out.extend(app.value("gnapKeyReference").map(|r| format!("ref:{r}")));
        out.retain(|one| !one.is_empty());
        out
    }

    /// `endForClientKeyChange()`: the grants bound to a key the client's
    /// entry no longer names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end_for_client_key_change(
        &self,
        identifier: &str,
        how: &Ending,
    ) -> usize {
        let Some(app) = self.service.application(identifier) else {
            return self.end_for_client(identifier, how);
        };
        self.end_for_keys_left(&app, how)
    }

    /// The same, of the entry as whoever changed it holds it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end_for_keys_left(&self, app: &Application, how: &Ending) -> usize {
        let named = self.entry_key_identities(app);
        self.end_where(how, |grant| {
            let held = self.grant_key_identities(grant);
            grant.client() == app.identifier
                && !js::truthy(&grant["client"]["classInstance"])
                && !held.is_empty()
                && !held.iter().any(|one| named.contains(one))
        })
    }

    /// `endForDeviceKeys()`: the grants bound to a key of a device.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end_for_device_keys(
        &self,
        thumbprints: &[String],
        how: &Ending,
    ) -> usize {
        let held: Vec<&String> =
            thumbprints.iter().filter(|t| !t.is_empty()).collect();
        if held.is_empty() {
            return 0;
        }
        self.end_where(how, |grant| {
            let client = &grant["client"];
            let mut own = Some(&client["key"])
                .filter(|key| key.is_object())
                .and_then(|key| {
                    let rules = self.service.certificate_rules();
                    keys::describe(key, None, rules).ok()
                })
                .map(|key| self.service.device_thumbprints(&key))
                .unwrap_or_default();
            own.push(js::or_empty(client.get("certSpki")));
            own.iter().any(|one| held.contains(&one))
        })
    }

    fn owner_problem(&self, name: &str) -> Option<Problem> {
        (!name.is_empty() && self.service.is_disabled(name)).then_some(
            Problem {
                code: codes::STS_GNAP_0730,
                why: "the resource owner's account is disabled",
            },
        )
    }

    fn client_problem(
        &self,
        identifier: &str,
        held: Option<&[String]>,
    ) -> Option<Problem> {
        if identifier.is_empty() || !self.service.register_readable() {
            return None;
        }
        let Some(app) = self.service.application(identifier) else {
            return gone("the client's application entry no longer exists");
        };
        let held = held.filter(|held| !held.is_empty())?;
        let named = self.entry_key_identities(&app);
        if named.is_empty() {
            return gone(
                "the client's application entry no longer carries a GNAP key",
            );
        }
        if held.iter().any(|one| named.contains(one)) {
            return None;
        }
        gone(
            "the client's application entry no longer names the key this \
             grant is bound to",
        )
    }

    fn grant_client_problem(&self, grant: &Json) -> Option<Problem> {
        let client = &grant["client"];
        let name = js::or_empty(client.get("identifier"));
        if js::truthy(&client["classInstance"]) {
            if !self.service.settings().unregistered_instances {
                return Some(Problem {
                    code: codes::STS_GNAP_0907,
                    why: "the client is an unregistered instance of its \
                          application, and gnap.unregisteredInstances is off",
                });
            }
            return self.client_problem(&name, None);
        }
        self.client_problem(&name, Some(&self.grant_key_identities(grant)))
    }

    /// `grantProblem()`: why a grant can no longer be used, if it cannot.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grant_problem(&self, grant: &Json) -> Option<Problem> {
        self.owner_problem(&js::or_empty(grant["ro"].get("username")))
            .or_else(|| self.grant_client_problem(grant))
    }

    /// `tokenProblem()`: the same of a token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token_problem(&self, record: &Json) -> Option<Problem> {
        let grant = self
            .store
            .grant(record["grantId"].as_str().unwrap_or(""))
            .filter(|grant| js::truthy(&grant["client"]));
        let mut owner = js::or_empty(record.get("username"));
        if owner.is_empty() {
            owner = grant
                .as_ref()
                .map(|grant| grant.owner().to_string())
                .unwrap_or_default();
        }
        self.owner_problem(&owner).or_else(|| match &grant {
            Some(grant) => self.grant_client_problem(grant),
            None => self
                .client_problem(&js::or_empty(record.get("instanceId")), None),
        })
    }
}
