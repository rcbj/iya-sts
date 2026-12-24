// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS SERVICE AS A RELYING PARTY OF A FEDERATION (`oidfed/oidfed_rp.ts`):
//! what a realm says of itself for the relationships it holds under a Trust
//! Anchor, and the OP of one of them as its Trust Chain has it now. The
//! sign-in is `family_federation`'s, which asks through [`Anchored`].

use std::sync::{Arc, Weak};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::ErrorCode;
use sts_core::realm;
use sts_federation::record::Record;
use sts_federation::relying::asks::acs_url;
use sts_oidfed::entity::Entity;
use sts_oidfed::refused::Denied;
use sts_oidfed::relying_party::{self, RP_ALG};
use tokio::runtime::Handle;

use super::host::Here;
use super::{dialling, Oidfed};
use crate::family::Anchored;

const RELATIONSHIPS: &str = "ou=federations";

/// What a relationship is resolved by.
const ASKED_BY: [&str; 6] = [
    "fedId",
    "fedRole",
    "fedProtocol",
    "fedTrustAnchor",
    "fedPeer",
    "fedScope",
];

fn told(record: &Record) -> Json {
    let mut out: Map<String, Json> = ASKED_BY
        .iter()
        .map(|name| (name.to_string(), json!(record.text(name))))
        .collect();
    let userinfo = record.text("fedUserinfoUrl");
    out.insert("fedUserinfoUrl".to_string(), json!(userinfo));
    Json::Object(out)
}

/// The door the sign-in asks through.
pub(super) struct Partners(pub Weak<Oidfed>);

impl Anchored for Partners {
    #[tracing::instrument(level = "debug", skip_all)]
    fn effective(
        &self,
        rt: &Handle,
        root: &str,
        record: &Record,
    ) -> Result<Record, (ErrorCode, String)> {
        let family = self.0.upgrade().ok_or_else(|| {
            let why = "the service is stopping".to_string();
            (sts_core::errors::codes::STS_FED_0148, why)
        })?;
        let asked = told(record).as_object().cloned().unwrap_or_default();
        let asked = asked.into_iter().collect();
        let here = Here::new(family, root.to_string());
        let entity = Entity::of(here, &realm::current_id());
        let work = async {
            let made = entity.effective_relationship(&asked).await;
            Ok::<_, Denied>(made)
        };
        let made = rt
            .block_on(dialling(work))
            .map_err(|no| (no.code, no.why))?
            .map_err(|no| (no.code, no.why))?;
        let mut out = record.clone();
        for (name, value) in &made {
            if !ASKED_BY.contains(&name.as_str()) {
                out.set(name, value.as_str().unwrap_or(""));
            }
        }
        Ok(out)
    }
}

impl Oidfed {
    /// The enabled relationships of a realm, as the live directory has them.
    fn relationships(&self, id: &str) -> Vec<Record> {
        let registry = &self.shared.deps.registry;
        let Some(one) = registry.get(id) else {
            return Vec::new();
        };
        let base = registry.base_dn_of(&one);
        let suffix = format!(",{RELATIONSHIPS},{base}").to_lowercase();
        let mut rows = self.register.live.rows_of(id);
        rows.retain(|(key, _)| key.ends_with(&suffix));
        rows.iter()
            .map(|(_, entry)| {
                let all = entry.attributes.iter();
                Record::from_attributes(
                    all.map(|(name, held)| (name.as_str(), held.clone())),
                )
            })
            .filter(Record::enabled)
            .collect()
    }

    /// `publicJwk()`: the ambient realm's key for [`RP_ALG`], under the name
    /// its signatures give it.
    fn protocol_key(&self) -> Option<Json> {
        let store = self.shared.deps.persistence.key_sets()?;
        let set = store.open(&realm::current_id())?;
        let curve = self.shared.deps.settings.value_of("oauth2.eddsaCurve");
        let (_, kid) = set.signer_for(RP_ALG, curve.as_str()).ok()?;
        let all = sts_store::key_sets::jwks_document(&set, None).ok()?;
        let all = all["keys"].as_array()?;
        let mut jwk = all.iter().find(|one| one["alg"] == RP_ALG)?.clone();
        for (name, value) in [("kid", kid.as_str()), ("use", "sig")] {
            jwk[name] = json!(value);
        }
        Some(jwk)
    }

    /// The ambient realm's `openid_relying_party` metadata; `None` where no
    /// relationship of it is under a Trust Anchor.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn relying_party(&self, base: &str) -> Option<Json> {
        let mut held = self.relationships(&realm::current_id());
        held.retain(Record::is_anchored);
        if held.is_empty() {
            return None;
        }
        let rows: Vec<Json> = held.iter().map(told).collect();
        relying_party::metadata(
            &rows,
            |one| acs_url(base, &Record::from_json(one)),
            self.protocol_key().as_ref(),
        )
    }

    /// Lets a sign-in find its OP through a federation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn offer_partners(self: &Arc<Self>) {
        let door = Arc::new(Partners(Arc::downgrade(self)));
        if self.shared.anchored.set(door).is_err() {
            tracing::debug!("oidfed: the OPs of a federation are offered.");
        }
    }
}
