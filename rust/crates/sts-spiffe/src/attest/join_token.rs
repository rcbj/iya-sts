// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! JOIN TOKENS: minting one (`SpiffeApi.issueJoinToken()`) and attesting
//! with it (`spiffe/spiffe_attestor_join_token.ts`).
//!
//! **The store is keyed by a digest of the token**, never by the token: it
//! is returned once, by [`JoinTokens::issue`], and kept nowhere.
//!
//! **A token is spent by one atomic claim** ([`OneTimeValues::claim`]) that
//! no two presentations of it can both win, on any node; the row in the
//! store says only that this server minted it. Reading the row and deleting
//! it later is not what makes it single-use.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use serde_json::{json, Map};
use sts_core::errors::codes;
use sts_core::log::tag;

use super::{Attested, Context, Evidence, NodeAttestor, Refusal, Status};
use crate::id::SpiffeId;
use crate::js;
use crate::ports::{number, Clock, Random};
use crate::registry::{
    sha256_hex, AuditNote, Registration, Registry, Selector,
};

/// The scope join tokens are claimed in.
pub const CLAIM_SCOPE: &str = "spiffe.join-token";

/// A join token this server holds: what is kept of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldToken {
    /// Seconds since the epoch; 0 for one that does not expire.
    pub expires_at: i64,
    /// The alias `CreateJoinToken` was asked for, or ''.
    pub agent_id: String,
}

/// The realm's unspent join tokens, by [`token_key`].
pub trait TokenStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<HeldToken>, String>;
    fn put(&self, key: &str, token: HeldToken) -> Result<(), String>;
    fn remove(&self, key: &str) -> Result<(), String>;
    /// Drops what expired at or before `now` and counts the rest.
    fn count_unexpired(&self, now: i64) -> Result<usize, String>;
}

/// What a claim won, to give back with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimHandle(pub String);

/// The outcome of claiming a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    Taken(ClaimHandle),
    /// Somebody else has it.
    Used,
    /// The store could not be asked, so nothing is known: refused.
    Unavailable(String),
}

/// Values that may be used once across every node (`cluster_claims`).
#[async_trait]
pub trait OneTimeValues: Send + Sync {
    /// ONE atomic check-and-record: of any number of claims of one value at
    /// once, exactly one is `Taken`. It is durable before it answers, and
    /// outside the operation's unit of work (D17): a claim another operation
    /// could not see until this one ended would let both win.
    async fn claim(&self, scope: &str, value: &str, ttl_ms: i64) -> Claim;
    /// Gives a claim back, only to whoever holds it.
    async fn release(&self, handle: &ClaimHandle);
}

/// `joinTokenKey(token)`: SHA-256 in base64url.
#[tracing::instrument(level = "debug", skip_all)]
pub fn token_key(token: &str) -> String {
    use base64::Engine;
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(token.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// `agentIdFor(trustDomain, token)`: the agent a token attests.
#[tracing::instrument(level = "debug", skip(token))]
pub fn agent_id_for(trust_domain: &str, token: &str) -> Result<String, String> {
    let suffix = sha256_hex(&format!("join_token|{}", js::trim(token)))?;
    Ok(SpiffeId::agent(trust_domain, "join_token", &suffix[..32])?.id)
}

/// What `CreateJoinToken` asks.
#[derive(Clone, Debug, Default)]
pub struct TokenAsk {
    /// Seconds; `spiffe.joinTokenTtl` where it is not positive.
    pub ttl: i64,
    /// A token the caller chose, or '' for one made here.
    pub token: String,
    /// An SPIFFE ID the token's agent is also to be known by, or ''.
    pub agent_id: String,
    pub actor: String,
    /// `grpc`, `api` or `internal`.
    pub channel: &'static str,
}

/// A minted token, the only time it is told.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedToken {
    pub token: String,
    pub expires_at: i64,
    pub agent_spiffe_id: String,
}

/// The join tokens of one realm.
#[derive(Clone, Copy)]
pub struct JoinTokens<'a> {
    pub tokens: &'a dyn TokenStore,
    pub registry: Registry<'a>,
}

impl JoinTokens<'_> {
    /// `issueJoinToken(request)`. The alias entry and the token are written
    /// in the caller's one unit of work, so neither exists without the
    /// other; the token is written last.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue(
        &self,
        trust_domain: &str,
        ask: &TokenAsk,
    ) -> Result<IssuedToken, Refusal> {
        let r = &self.registry;
        let internal = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0075, Status::Unavailable, why)
        };
        let now = r.clock.now_ms().div_euclid(1000);
        let ttl = if ask.ttl > 0 {
            ask.ttl
        } else {
            number(r.settings, "spiffe.joinTokenTtl")
        };
        let token = match js::trim(&ask.token) {
            "" => new_token(r.random).map_err(internal)?,
            chosen => chosen.to_string(),
        };
        let key = token_key(&token);
        let expires_at = now.saturating_add(ttl);
        let held = self.tokens.count_unexpired(now).map_err(internal)?;
        let known = self.tokens.get(&key).map_err(internal)?.is_some();
        if !known && held as i64 >= number(r.settings, "spiffe.maxJoinTokens") {
            return Err(Refusal::new(
                codes::STS_SPIFFE_0059,
                Status::ResourceExhausted,
                format!(
                    "This realm already holds {held} unexpired join token(s), \
                     which is spiffe.maxJoinTokens. Nothing was evicted — a \
                     token already handed to an agent stays good until it is \
                     spent or expires. Wait for one to expire, create tokens \
                     with a shorter ttl, or raise the setting."
                ),
            ));
        }
        let agent = agent_id_for(trust_domain, &token).map_err(internal)?;
        if !ask.agent_id.is_empty() {
            let refused = |before: &str, errors: Vec<String>| {
                Refusal::new(
                    codes::STS_SPIFFE_0084,
                    Status::InvalidArgument,
                    format!("{before}: {}", errors.join(" ")),
                )
            };
            let alias = Registration {
                spiffe_id: ask.agent_id.clone(),
                parent_id: agent.clone(),
                selectors: vec![Selector::new("spiffe_id", agent.clone())],
                ..Registration::default()
            };
            r.check(&alias, trust_domain).map_err(|e| {
                refused(
                    "agent_id cannot name this join token's agent",
                    e.errors,
                )
            })?;
            r.create_entry(&alias, "join token alias", trust_domain, "")
                .map_err(|e| {
                    refused(
                        "agent_id could not be registered as this join \
                         token's alias, so no token was issued",
                        e.errors,
                    )
                })?;
        }
        let kept = HeldToken {
            expires_at,
            agent_id: ask.agent_id.clone(),
        };
        self.tokens.put(&key, kept).map_err(internal)?;
        let mut detail = Map::new();
        detail.insert("ttl".into(), json!(ttl));
        detail.insert("agentId".into(), json!(ask.agent_id));
        r.observer.audit(AuditNote {
            action: "spiffe.agent.create",
            actor: ask.actor.clone(),
            channel: ask.channel,
            target: ask.agent_id.clone(),
            summary: "A join token was created".into(),
            detail: detail.into(),
        });
        Ok(IssuedToken {
            token,
            expires_at,
            agent_spiffe_id: agent,
        })
    }
}

/// `crypto.randomToken(256)`: 256 bits, in base64url.
fn new_token(random: &dyn Random) -> Result<String, String> {
    use base64::Engine;
    let bytes = random.bytes(32)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// `JoinTokenAttestor`.
pub struct JoinToken {
    pub tokens: Arc<dyn TokenStore>,
    pub claims: Arc<dyn OneTimeValues>,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl NodeAttestor for JoinToken {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "join_token"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "A token this server minted with CreateJoinToken: unexpired, \
         unspent, and spent once across every node."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let text = String::from_utf8_lossy(ctx.payload);
        let presented = js::trim(&text);
        if presented.is_empty() {
            return Err(Refusal::new(
                codes::STS_SPIFFE_0054,
                Status::InvalidArgument,
                "A join_token attestation carries the token as \
                 params.data.payload, and this one is empty.",
            ));
        }
        let key = token_key(presented);
        let now = self.clock.now_ms().div_euclid(1000);
        let held =
            self.tokens.get(&key).map_err(unproved)?.ok_or_else(|| {
                Refusal::new(
                    codes::STS_SPIFFE_0055,
                    Status::PermissionDenied,
                    "That join token was not issued by this server, or it has \
                 already been spent — a join token is single-use, and the one \
                 it attested is on /admin/spiffe/agents. Ask for a new one \
                 with CreateJoinToken.",
                )
            })?;
        if held.expires_at != 0 && held.expires_at < now {
            if let Err(why) = self.tokens.remove(&key) {
                tracing::debug!("an expired join token was kept: {why}");
            }
            let at = sts_pki::foreign::iso_ms(held.expires_at * 1000);
            return Err(Refusal::new(
                codes::STS_SPIFFE_0056,
                Status::PermissionDenied,
                format!(
                    "That join token expired at {at}. It has been discarded; \
                     ask for another with CreateJoinToken, which takes a ttl."
                ),
            ));
        }
        // The claim outlives the token, so a row still to be seen after it
        // was spent is refused for as long as it could be read.
        let left = if held.expires_at == 0 {
            0
        } else {
            (held.expires_at - now) * 1000 + 60_000
        };
        let claim =
            self.claims.claim(CLAIM_SCOPE, &key, left.max(60_000)).await;
        let handle = match claim {
            Claim::Taken(handle) => handle,
            Claim::Used => {
                return Err(Refusal::new(
                    codes::STS_SPIFFE_0055,
                    Status::PermissionDenied,
                    "That join token was not issued by this server, or it \
                     has already been spent — a join token is single-use. Ask \
                     for a new one with CreateJoinToken.",
                ))
            }
            Claim::Unavailable(why) => return Err(unproved(why)),
        };
        let evidence = Spending {
            tokens: self.tokens.clone(),
            claims: self.claims.clone(),
            key,
            handle,
            state: Mutex::new(State::Claimed),
        };
        let named = (|| {
            Ok::<_, String>((
                agent_id_for(ctx.trust_domain, presented)?,
                sha256_hex(presented)?,
            ))
        })();
        let (agent_id, digest) = match named {
            Ok(both) => both,
            Err(why) => {
                evidence.release().await;
                return Err(Refusal::new(
                    codes::STS_SPIFFE_0095,
                    Status::Internal,
                    why,
                ));
            }
        };
        Ok(Attested {
            agent_id,
            selectors: vec![Selector::new(
                "join_token",
                format!("token-sha256:{}", &digest[..16]),
            )],
            can_reattest: false,
            method: "agent attestation (join token)".into(),
            note: "attested with a join token this server minted and has now \
                   spent"
                .into(),
            evidence: Some(Box::new(evidence)),
        })
    }
}

fn unproved(why: String) -> Refusal {
    tracing::error!(
        "{}spiffe: a join token could not be proved unspent ({why}); the \
         attestation is refused.",
        tag(codes::STS_SPIFFE_0075)
    );
    Refusal::new(
        codes::STS_SPIFFE_0075,
        Status::Unavailable,
        "This server could not check the join token just now. Retry.",
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Claimed,
    Spent,
    Released,
}

struct Spending {
    tokens: Arc<dyn TokenStore>,
    claims: Arc<dyn OneTimeValues>,
    key: String,
    handle: ClaimHandle,
    state: Mutex<State>,
}

impl Spending {
    /// Moves to `to` where `from` admits it, answering what it was.
    fn turn(&self, to: State, from: impl Fn(State) -> bool) -> Option<State> {
        let mut state =
            self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let was = *state;
        from(was).then(|| {
            *state = to;
            was
        })
    }
}

#[async_trait]
impl Evidence for Spending {
    #[tracing::instrument(level = "debug", skip_all)]
    async fn commit(&self) -> Result<(), String> {
        if self.turn(State::Spent, |s| s == State::Claimed).is_some() {
            self.tokens.remove(&self.key)?;
            tracing::info!(
                "spiffe: a join token has been spent and cannot be used again."
            );
        }
        Ok(())
    }

    /// After a commit, the claim is given back only when the operation that
    /// removed the token was itself undone, so the token is there again. It
    /// is therefore called once that operation has ENDED.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn release(&self) {
        let undone = matches!(self.tokens.get(&self.key), Ok(Some(_)));
        let may = |s| s == State::Claimed || (s == State::Spent && undone);
        if self.turn(State::Released, may).is_some() {
            self.claims.release(&self.handle).await;
        }
    }
}
