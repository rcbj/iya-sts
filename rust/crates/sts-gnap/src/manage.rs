// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Token management (`gnap/gnap_grants.ts`; RFC 9635 section 6): a client
//! instance rotates an access token, onto a new key if it proves both, or
//! revokes it.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;

use crate::grants::{Answer, Grants};
use crate::issuing::{describe_token, manage_member, token_answer};
use crate::keys::{Method, PresentedKey};
use crate::proof::{self, Body, VerifiedKey};
use crate::refusal::Refusal;
use crate::revocation::is_live;
use crate::service::{
    AuditRow, Event, Incoming, Outcome, Service, Signal, TokenMint,
};
use crate::store::{lifetime_ended, list, Claim, Grant, Once, FINALIZED};
use crate::tokens::MintContext;
use crate::{js, request};

const LINEAGE: usize = 20;

/// What a management request is about.
struct Managing {
    record: Json,
    grant: Option<Grant>,
    body: Body,
    presented: String,
}

fn rotation(
    code: sts_core::errors::ErrorCode,
    why: impl Into<String>,
) -> Refusal {
    Refusal::new(code, why).answered("invalid_rotation")
}

fn unproved(refusal: Refusal) -> Refusal {
    refusal.answered("invalid_client").status(401)
}

impl<S: Service, M: TokenMint> Grants<'_, S, M> {
    /// `manageToken()`: a request to a token's management URI. The
    /// management token is spent before anything is done, and handed back
    /// when the answer leaves it the live one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn manage(
        &self,
        incoming: &Incoming<'_>,
        handle: &str,
    ) -> Result<Answer, Refusal> {
        let deleting = incoming.request.method == "DELETE";
        let error = if deleting {
            "invalid_request"
        } else {
            "invalid_rotation"
        };
        let found = proof::presented_token(&incoming.request)
            .and_then(|t| Some((self.store.by_management(handle, &t)?, t)));
        let Some((record, presented)) = found else {
            return Err(Refusal::new(
                codes::STS_GNAP_0150,
                "the token management URI and access token do not identify a \
                 token (RFC 9635 section 6).",
            )
            .answered(error)
            .status(401));
        };
        let grant = self.store.grant(record["grantId"].as_str().unwrap_or(""));
        let body = proof::read_body(&incoming.request, incoming.raw.to_vec())?;
        let key = if js::truthy(&record["key"]) {
            record["key"].clone()
        } else {
            grant
                .as_ref()
                .map_or(Json::Null, |g| g["client"]["key"].clone())
        };
        let key = self.describe(&key).map_err(unproved)?;
        let about = Managing {
            record,
            grant,
            body,
            presented: presented.clone(),
        };
        let mut spent = None;
        let result = if deleting {
            self.revoke_one(incoming, about, key, &mut spent).await
        } else {
            self.rotate(incoming, about, key, &mut spent).await
        };
        if let Some(claim) = &spent {
            if self.store.by_management(handle, &presented).is_some() {
                self.service.release(claim).await;
            }
        }
        result
    }

    async fn spend_management(
        &self,
        presented: &str,
        error: &'static str,
        spent: &mut Option<Claim>,
    ) -> Result<(), Refusal> {
        let claim = self
            .store
            .spend(Once::Management, presented, 0)
            .await
            .map_err(|e| {
                let why = if e.used {
                    "the token management URI and access token do not \
                     identify a token (RFC 9635 section 6)."
                } else {
                    "this authorization server could not confirm the token \
                     management access token is unused; retry shortly."
                };
                Refusal::new(e.code, why).answered(error).status(401)
            })?;
        self.service.release_on_rollback(&claim);
        *spent = Some(claim);
        Ok(())
    }

    fn failed(&self, record: &Json, error: &str) {
        let client = js::or_empty(record.get("instanceId"));
        self.count(&client, "proof.failed", json!({ "gnapError": error }));
    }

    /// Section 6.2.
    async fn revoke_one(
        &self,
        incoming: &Incoming<'_>,
        about: Managing,
        key: PresentedKey,
        spent: &mut Option<Claim>,
    ) -> Result<Answer, Refusal> {
        let Managing {
            mut record,
            grant,
            body,
            presented,
        } = about;
        let client = grant.as_ref().map_or("", |g| g.client());
        let trust = self.mtls_trust_of(client);
        let proved =
            match self.prove(incoming, &body, key, Some(&presented), trust) {
                Ok(unspent) => unspent.spend(self.service).await,
                Err(e) => Err(e),
            };
        proved.map_err(|e| {
            self.failed(&record, "invalid_client");
            unproved(e)
        })?;
        self.spend_management(&presented, "invalid_request", spent)
            .await?;
        self.end_token(&mut record, "revoked by the client instance");
        self.store.drop_management(&mut record);
        self.store.save_token(&record);
        self.disown(&record, "GNAP token management");
        let name = js::or_empty(record.get("instanceId"));
        self.count(&name, "token.revoked", json!({}));
        self.audit(AuditRow {
            action: "gnap.token.revoke",
            outcome: Outcome::Success,
            channel: "http",
            actor: name.clone(),
            target: name,
            summary: "A GNAP access token was revoked by its client instance"
                .to_string(),
            detail: json!({
                "jti": record["jti"], "format": record["format"],
            }),
        });
        self.service.tell(Event::Signal(Signal::TokenRevoked {
            record: &record,
            grant: grant.as_deref(),
        }));
        Ok(Answer::empty())
    }

    /// The key a rotation asks for, when it may be asked for at all.
    fn next_key(
        &self,
        record: &Json,
        key: Option<&Json>,
    ) -> Result<Option<PresentedKey>, Refusal> {
        let Some(key) = key else {
            return Ok(None);
        };
        let server = js::or_empty(record.get("as"));
        let offered = self
            .capabilities(&server)
            .get("key_rotation_supported")
            .is_none_or(|v| *v != false);
        if !self.service.settings().key_rotation || !offered {
            return Err(Refusal::new(
                codes::STS_GNAP_0151,
                "this authorization server does not allow rotating an access \
                 token's key (RFC 9635 section 6.1.1).",
            )
            .answered("key_rotation_not_supported"));
        }
        if !js::truthy(&record["key"]) {
            return Err(rotation(
                codes::STS_GNAP_0152,
                "a bearer token has no key to rotate (RFC 9635 section \
                 6.1.1).",
            ));
        }
        self.describe(key)
            .map(Some)
            .map_err(|e| e.answered("invalid_rotation"))
    }

    /// Prove the key a token is bound to, and the one it is to be bound to.
    /// What is answered is the new one, proved.
    async fn prove_rotation(
        &self,
        incoming: &Incoming<'_>,
        about: &Managing,
        key: PresentedKey,
        next: Option<PresentedKey>,
    ) -> Result<Option<VerifiedKey>, Refusal> {
        let client = about.grant.as_ref().map_or("", |g| g.client());
        let trust = self.mtls_trust_of(client);
        let presented = Some(about.presented.as_str());
        let rotating = next.is_some();
        let proved = match next {
            None => {
                match self.prove(incoming, &about.body, key, presented, trust) {
                    Ok(unspent) => {
                        unspent.spend(self.service).await.map(|_| None)
                    }
                    Err(e) => Err(e),
                }
            }
            Some(next) => {
                let proving =
                    self.proving(incoming, &about.body, presented, trust);
                match proof::verify_rotation(&proving, key, next) {
                    Ok(unspent) => unspent
                        .spend(self.service)
                        .await
                        .map(|both| Some(both.new)),
                    Err(e) => Err(e),
                }
            }
        };
        proved.map_err(|e| {
            self.failed(&about.record, e.gnap_error);
            if e.gnap_error == "key_rotation_not_supported" {
                e.status(400)
            } else if rotating {
                e.status(401)
            } else {
                unproved(e)
            }
        })
    }

    /// Sections 6.1 and 6.1.1.
    async fn rotate(
        &self,
        incoming: &Incoming<'_>,
        about: Managing,
        key: PresentedKey,
        spent: &mut Option<Claim>,
    ) -> Result<Answer, Refusal> {
        if let Some(ended) = self.token_problem(&about.record) {
            return Err(rotation(
                codes::STS_GNAP_0732,
                format!("this access token cannot be rotated: {}.", ended.why),
            ));
        }
        let asked = request::rotation(about.body.json.as_ref())?;
        let next = self.next_key(&about.record, asked.as_ref())?;
        let next = self.prove_rotation(incoming, &about, key, next).await?;
        self.spend_management(&about.presented, "invalid_rotation", spent)
            .await?;
        let Managing {
            mut record,
            mut grant,
            ..
        } = about;
        let jti = js::or_empty(record.get("jti"));
        let revoked = || {
            rotation(
                codes::STS_GNAP_0153,
                "a revoked access token cannot be rotated.",
            )
        };
        if js::truthy(&record["revoked"]) || self.service.is_revoked(&jti) {
            return Err(revoked());
        }
        if let Some(held) = &mut grant {
            if held.state() == FINALIZED && !is_live(held) {
                return Err(rotation(
                    codes::STS_GNAP_0154,
                    "the grant this token belongs to is finalized.",
                ));
            }
        }
        let iat = self.service.now();
        let bound = grant.as_deref().unwrap_or(&record);
        if lifetime_ended(bound, iat) {
            if let Some(held) = &mut grant {
                if held.state() != FINALIZED {
                    self.finalize(
                        held,
                        "the grant lifetime ended",
                        crate::grants::Reason::Expired,
                        None,
                    );
                }
            }
            return Err(rotation(
                codes::STS_GNAP_0791,
                "the grant this token was issued under has reached the end \
                 of its lifetime (gnap.grantLifetimeS), so the token cannot \
                 be rotated; make a new grant request (RFC 9635 section 6.1).",
            ));
        }
        let at = |name: &str| match js::number_or_zero(record.get(name)) {
            0.0 => iat,
            at => at as i64,
        };
        let lifetime = Self::capped(bound, iat, (at("exp") - at("iat")).max(1));
        let grant_id = [&record["grant"], &record["grantId"]]
            .into_iter()
            .find(|v| js::truthy(v))
            .cloned()
            .unwrap_or(Json::Null);
        let confirmation: Json = match &next {
            Some(next) => next.key().confirmation().to_json(),
            None => record["cnf"].clone(),
        };
        let mut model = json!({});
        for name in [
            "iss",
            "sub",
            "aud",
            "instanceId",
            "access",
            "flags",
            "label",
            "act",
        ] {
            model[name] = record[name].clone();
        }
        model["jti"] = json!(self.store.handle(16));
        model["cnf"] = confirmation;
        model["iat"] = json!(iat);
        model["nbf"] = json!(iat);
        model["exp"] = json!(iat + lifetime);
        model["grant"] = grant_id;
        let targets: Vec<String> = list(&record["rsIdentifiers"])
            .iter()
            .map(js::string)
            .collect();
        let with = MintContext {
            base: incoming.base.to_string(),
            set_id: record["grantId"].as_str().map(str::to_string),
            session_id: None,
            resource_server: self.server_for(&targets),
            application: Some(js::or_empty(record.get("instanceId"))),
            username: Some(js::or_empty(record.get("username"))),
        };
        let format = js::or_empty(record.get("format"));
        let minted = match self.tokens.mint(&format, &model, &with).await {
            Ok(minted) => minted,
            Err(e) => {
                tracing::error!(
                    code = %codes::STS_GNAP_0155,
                    format,
                    why = %e,
                    "gnap: a rotated token could not be minted"
                );
                return Err(rotation(
                    codes::STS_GNAP_0155,
                    "the token could not be rotated.",
                ));
            }
        };
        // The token or its grant may have ended while the new one was made.
        let ended = self
            .store
            .token(&jti)
            .is_none_or(|now| js::truthy(&now["revoked"]))
            || self.service.is_revoked(&jti)
            || grant.as_ref().is_some_and(|g| self.store.ended_since(g));
        if ended {
            return Err(revoked());
        }
        let mut row = record.clone();
        if let (Some(row), Json::Object(model)) =
            (row.as_object_mut(), model.clone())
        {
            row.extend(model);
        }
        if let Some(next) = &next {
            row["key"] = next.key().value.clone();
            row["proof"] = next.key().proof.to_json();
        }
        row["rotatedFrom"] = json!(jti);
        row["revoked"] = json!(false);
        row["createdAt"] = json!(iat);
        row["manageHandle"] = Json::Null;
        row["manageHash"] = Json::Null;
        let mut row = self.keep_token(row, &minted);
        self.end_token(&mut record, "rotated");
        record["rotatedTo"] = row["jti"].clone();
        self.store.move_management(&mut record, &mut row);
        self.store.save_token(&record);
        self.disown(&record, "GNAP rotation");
        let value = self.store.issue_management(&mut row);
        self.store.save_token(&row);
        if let Some(grant) = &mut grant {
            self.follow(incoming, grant, &row, next.as_ref());
        }
        let name = js::or_empty(record.get("instanceId"));
        let what = if next.is_some() {
            "token.key_rotated"
        } else {
            "token.rotated"
        };
        self.count(&name, what, json!({ "format": format }));
        let onto = if next.is_some() {
            " onto a new key"
        } else {
            ""
        };
        self.audit(AuditRow {
            action: "gnap.token.rotate",
            outcome: Outcome::Success,
            channel: "http",
            actor: name.clone(),
            target: name,
            summary: format!("A GNAP access token was rotated{onto}"),
            detail: json!({
                "from": jti, "to": row["jti"], "format": format,
            }),
        });
        let mut answer =
            token_answer(&minted, list(&row["access"]), &json!(lifetime));
        describe_token(&mut answer, &row);
        answer["manage"] = manage_member(incoming, &row, &value);
        Ok(Answer::ok(json!({ "access_token": answer })))
    }

    /// The grant of a rotated token goes on with the new one, and is bound
    /// to the new key where there is one.
    fn follow(
        &self,
        incoming: &Incoming,
        grant: &mut Grant,
        row: &Json,
        next: Option<&VerifiedKey>,
    ) {
        let mut held = list(&grant["tokens"]).to_vec();
        held.push(row["jti"].clone());
        grant["tokens"] = Json::Array(held);
        let Some(next) = next.map(VerifiedKey::key) else {
            self.store.save_continued(grant, "token rotated");
            return;
        };
        let before = self.key_identity_of(&grant["client"]["key"]);
        if !before.is_empty() {
            let mut lineage = list(&grant["client"]["keyLineage"]).to_vec();
            lineage.push(json!(before));
            let old = lineage.len().saturating_sub(LINEAGE);
            grant["client"]["keyLineage"] = Json::Array(lineage.split_off(old));
        }
        let spki = if next.proof.method == Method::Mtls {
            self.presented_spki(incoming)
        } else {
            String::new()
        };
        grant["client"]["key"] = next.value.clone();
        grant["client"]["keyIdentity"] = json!(next.identity);
        grant["client"]["certSpki"] = json!(spki);
        self.store.save(grant, "token key rotated");
    }
}
