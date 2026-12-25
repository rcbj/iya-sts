// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN AI AGENT AT `/protected` AND AT THE REVERSE PROXY (#3028): the
//! service decides what it may do, by `POST /access/v1/evaluation`, and
//! never the pulled policies alone.
//!
//! **WHO ACTS IS READ FROM WHAT WAS VERIFIED** ([`Actors`]): the token's
//! `sts_agent`, every level of its `act`, its subject and its client where
//! it names no person, and the client certificate of the connection. On
//! `/protected` the same names are what the caller asserts, as its subject
//! is.
//!
//! **TWO KINDS OF ANSWER TO "IS IT AN AGENT".** A token that names an agent
//! or a delegation says so itself ([`Actors::stated`]): it is asked about
//! whatever the catalogue says, and a service that does not know the agent
//! is a refusal. Any other party is asked about only while the realm has an
//! agent, and the service's answer says whether it is one: an answer with
//! no `context.sts_agent` is about somebody else, and the pulled policy's
//! decision stands. A name that is plainly a person's is not asked about.
//!
//! **THE PULLED POLICY IS ASKED FIRST AND MUST PERMIT TOO.** Its refusal
//! costs no round trip, and it is what the route's administrator chose; it
//! can refuse an agent and never permit one.
//!
//! **ONE QUESTION IS THE USUAL CASE**, the acting agent's: its delegation's
//! whole chain is the service's to read. Where a request names several
//! parties and none is stated, each is asked, one after the other, inside
//! ONE `authzenForwardTimeoutMs` for all of them.

use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::authzen::{forward_to, Forwarded};
use crate::listener::Peer;
use crate::service::Pep;
use crate::sync::{names_no_person, Catalogue};

/// The most parties one request is asked about. More is a refusal: which of
/// them is an agent would not be known.
const MOST_PARTIES: usize = 8;

/// The subject type of a name that says nothing about itself. It is not one
/// of the service's types of a person, so the id may be a client's.
const PARTY: &str = "party";

/// The parties of one request that may be an agent, and what the credential
/// said about the delegation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Actors {
    /// The credential itself says that an agent acts.
    pub stated: bool,
    /// `(subject.type, subject.id)`, the stated agent first.
    parties: Vec<(&'static str, String)>,
    /// `context.sts_agent`, for the service to look up.
    named: Map<String, Value>,
    /// The token is bound to a certificate, which was proved with it.
    bound: bool,
}

/// Why a request that the pulled policy permitted is refused.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentRefusal {
    pub code: &'static str,
    pub why: String,
    /// The service could not be asked or did not answer: a PEP failure.
    pub failure: bool,
}

fn text<'a>(claims: &'a Value, name: &str) -> &'a str {
    claims[name].as_str().map(str::trim).unwrap_or("")
}

/// A claim that is one string or a list of them, as a list.
fn list(value: &Value) -> Vec<String> {
    match value {
        Value::String(one) => vec![one.clone()],
        Value::Array(all) => all
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

impl Actors {
    fn add(&mut self, kind: &'static str, id: &str) {
        if !self.parties.iter().any(|(k, i)| *k == kind && i == id) {
            self.parties.push((kind, id.to_string()));
        }
    }

    /// Who acts, by a verified credential's claims.
    ///
    /// `username` is the service's claim for the PERSON a token is about,
    /// so a token that has one, and says nothing of an agent, a delegation
    /// or an actor, is a person's.
    pub fn of_claims(claims: &Value) -> Actors {
        let mut out = Actors {
            bound: !text(&claims["cnf"], "x5t#S256").is_empty(),
            ..Actors::default()
        };
        for (member, claim) in
            [("delegation", "relationshipId"), ("session", "sessionId")]
        {
            let value = text(claims, claim);
            if !value.is_empty() {
                out.named.insert(member.into(), json!(value));
            }
        }
        let agent = text(claims, "sts_agent");
        out.stated = !agent.is_empty()
            || out.named.contains_key("delegation")
            || text(claims, "situation").starts_with("agent-");
        if !agent.is_empty() {
            out.add("agent", agent);
        }
        // EVERY LEVEL OF `act`, the current actor outermost. Another
        // issuer's name means something only with its issuer.
        let issuer = text(claims, "iss");
        let mut act = &claims["act"];
        let mut actors = Vec::new();
        while act.is_object() && actors.len() <= MOST_PARTIES {
            let sub = text(act, "sub").to_string();
            let from = text(act, "iss");
            actors.push(if !from.is_empty() && from != issuer {
                ("workload", json!([from, "", sub]).to_string())
            } else {
                (PARTY, sub)
            });
            act = &act["act"];
        }
        let subject = text(claims, "sub");
        let username = text(claims, "username");
        if out.stated {
            // The agent that acts, and its delegation is its chain.
            if out.parties.is_empty() {
                match actors.first() {
                    Some((kind, id)) => out.add(kind, id),
                    None => out.add(PARTY, subject),
                }
            }
            let client = text(claims, "client_id");
            if !client.is_empty() {
                out.named.insert("client".into(), json!(client));
            }
            let scopes: Vec<&str> =
                text(claims, "scope").split_whitespace().collect();
            if !scopes.is_empty() {
                out.named.insert("scopes".into(), json!(scopes));
            }
            let audiences = list(&claims["aud"]);
            if !audiences.is_empty() {
                out.named.insert("audiences".into(), json!(audiences));
            }
            // The one transaction a token issued on an approval carries.
            if let Some([one]) = claims["authorization_details"]
                .as_array()
                .map(Vec::as_slice)
            {
                if one.is_object() {
                    out.named.insert("transaction".into(), one.clone());
                }
            }
            return out;
        }
        for (kind, id) in actors {
            out.add(kind, &id);
        }
        if !username.is_empty() {
            if names_no_person(username) {
                out.add(PARTY, username);
            }
        } else {
            // A client's own token names it twice, and is one question.
            let client = text(claims, "client_id");
            let itself = subject.strip_prefix("urn:sts:client:");
            if !subject.is_empty() {
                out.add(PARTY, subject);
            }
            if !client.is_empty() && itself != Some(client) {
                out.add(PARTY, client);
            }
        }
        out
    }

    /// And the certificate of the connection: its fingerprint, and the
    /// SPIFFE ID it carries. One the token is BOUND to was already proved to
    /// be the acting agent's own, which is the question asked.
    pub fn with_peer(mut self, peer: Option<&Peer>) -> Actors {
        let Some(peer) = peer else {
            return self;
        };
        if !(self.stated && self.bound) {
            for id in &peer.spiffe_ids {
                self.add(PARTY, id);
            }
            self.add(
                "certificate",
                &format!("certificate-sha256:{}", peer.sha256),
            );
        }
        self
    }

    /// Whether the service has to be asked at all.
    pub(crate) fn to_ask(&self, catalogue: &Catalogue) -> bool {
        self.stated
            || (!self.parties.is_empty()
                && (!catalogue.loaded || catalogue.agent_subjects.held))
    }
}

/// The evaluation asked about one party. What the credential said of a
/// delegation is about the acting agent, so it goes with that one alone.
fn question(
    actors: &Actors,
    index: usize,
    resource: &str,
    action: &str,
) -> Value {
    let (kind, id) = &actors.parties[index];
    let mut body = json!({
        "subject": { "type": kind, "id": id },
        "action": { "name": action },
        "resource": { "type": "url", "id": resource },
        "context": {}
    });
    if index == 0 && actors.stated && !actors.named.is_empty() {
        body["context"]["sts_agent"] = json!(actors.named);
    }
    body
}

impl Pep {
    /// Whether an agent acts here and may not, asked of the service. `None`
    /// is "nobody here is an agent, or the service permits it".
    ///
    /// `application` is the one asked about; empty leaves it to this PEP's
    /// own scope at the service.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn agent_refusal(
        &self,
        actors: &Actors,
        application: &str,
        resource: &str,
        action: &str,
    ) -> Option<AgentRefusal> {
        if !actors.to_ask(&self.sync.catalogue()) {
            return None;
        }
        let unknown = |why: &str| AgentRefusal {
            code: "STS-XPEP-0149",
            why: why.to_string(),
            failure: false,
        };
        if actors.parties.len() > MOST_PARTIES
            || actors.parties.iter().any(|(_, id)| id.is_empty())
        {
            return Some(unknown(
                "the request names more parties than can be asked about, or \
                 one with no name, so whether an AI agent acts cannot be told",
            ));
        }
        let timeout = self.options.now().authzen_forward_timeout_ms;
        let until = Instant::now() + Duration::from_millis(timeout);
        for index in 0..actors.parties.len() {
            let left = until.saturating_duration_since(Instant::now());
            // A request to the service has at least a millisecond, and one
            // that has no more times out, which is a refusal.
            let left = u64::try_from(left.as_millis()).unwrap_or(timeout);
            let one = forward_to(
                self.sync.client(),
                &question(actors, index, resource, action),
                application,
                Forwarded::Agent,
                "",
                left.max(1),
            )
            .await;
            self.sync.count_forwarded();
            if let Some((_, why)) = one.error {
                return Some(AgentRefusal {
                    code: one.code,
                    why,
                    failure: true,
                });
            }
            let agent = one
                .context
                .as_ref()
                .is_some_and(|c| c["sts_agent"].is_object());
            if agent && !one.decision {
                return Some(AgentRefusal {
                    code: "STS-XPEP-0148",
                    why: "the service refused this action to the AI agent \
                          that acts"
                        .into(),
                    failure: false,
                });
            }
            if !agent && actors.stated && index == 0 {
                return Some(unknown(
                    "the credential says that an AI agent acts, and the \
                     service knows none by that name",
                ));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URN: &str = "urn:uuid:7c0f2d3e-1111-4222-8333-444455556666";

    fn parties(claims: &Value) -> Vec<(&'static str, String)> {
        Actors::of_claims(claims).parties
    }

    fn peer(spiffe_ids: &[&str]) -> Peer {
        Peer {
            sha256: "ab".into(),
            subject: "CN=x".into(),
            verified: false,
            why: String::new(),
            spiffe_ids: spiffe_ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_persons_token_names_nobody_to_ask_about() {
        let person = json!({ "iss": "i", "sub": URN, "username": "alice",
                             "client_id": "web" });
        assert_eq!(Actors::of_claims(&person), Actors::default());
    }

    #[test]
    fn a_token_that_names_an_agent_says_so() {
        let claims = json!({ "iss": "i", "sub": "urn:uuid:p",
            "username": "alice", "client_id": "bot", "aud": "api",
            "scope": "a b", "relationshipId": "d-1", "sessionId": "s-1",
            "act": { "sub": "bot", "act": { "sub": "first" } } });
        let out = Actors::of_claims(&claims);
        assert!(out.stated);
        assert_eq!(out.parties, [(PARTY, "bot".to_string())]);
        assert_eq!(
            Value::Object(out.named),
            json!({ "delegation": "d-1", "session": "s-1", "client": "bot",
                    "scopes": ["a", "b"], "audiences": ["api"] })
        );
        let own = json!({ "sub": "bot", "client_id": "bot",
                          "sts_agent": URN });
        let out = Actors::of_claims(&own);
        assert!(out.stated);
        assert_eq!(out.parties, [("agent", URN.to_string())]);
        assert!(
            Actors::of_claims(&json!({ "sub": URN, "username": "alice",
                "situation": "agent-for-person" }))
            .stated
        );
    }

    #[test]
    fn every_party_that_is_no_person_is_asked_about() {
        assert_eq!(
            parties(&json!({ "iss": "i", "sub": "urn:uuid:p",
                "username": "alice", "client_id": "web",
                "act": { "sub": "one", "act": { "sub": "two", "iss": "far",
                         "act": { "sub": "three", "iss": "i" } } } })),
            [
                (PARTY, "one".to_string()),
                ("workload", r#"["far","","two"]"#.to_string()),
                (PARTY, "three".to_string())
            ]
        );
        assert_eq!(
            parties(&json!({ "sub": "urn:sts:client:job",
                             "client_id": "job" })),
            [(PARTY, "urn:sts:client:job".to_string())]
        );
        assert_eq!(
            parties(&json!({ "sub": URN, "client_id": "job" })),
            [(PARTY, URN.to_string()), (PARTY, "job".to_string())]
        );
        // A username that is an agent's name is no person's.
        assert_eq!(
            parties(&json!({ "sub": URN, "username": URN })),
            [(PARTY, URN.to_string())]
        );
    }

    #[test]
    fn a_certificate_is_a_party_unless_the_token_is_bound_to_it() {
        let person = json!({ "username": "alice" });
        let bound = json!({ "username": "alice",
                            "cnf": { "x5t#S256": "q" } });
        let shown = peer(&["spiffe://realm/bot"]);
        let both = [
            (PARTY, "spiffe://realm/bot".to_string()),
            ("certificate", "certificate-sha256:ab".to_string()),
        ];
        // A person's token bound to a certificate says nothing of whose.
        for claims in [&person, &bound] {
            let actors = Actors::of_claims(claims);
            assert_eq!(actors.clone().with_peer(Some(&shown)).parties, both);
            assert_eq!(actors.clone().with_peer(None), actors);
        }
        let agent = Actors::of_claims(&json!({ "sts_agent": URN,
            "cnf": { "x5t#S256": "q" } }));
        assert_eq!(agent.clone().with_peer(Some(&shown)), agent);
        let agent = Actors::of_claims(&json!({ "sts_agent": URN }));
        assert_eq!(agent.with_peer(Some(&shown)).parties.len(), 3);
    }

    #[test]
    fn who_is_asked_about_depends_on_the_catalogue_unless_stated() {
        let party = Actors::of_claims(&json!({ "sub": "job" }));
        let stated = Actors::of_claims(&json!({ "sts_agent": URN }));
        let none = Catalogue {
            loaded: true,
            ..Catalogue::default()
        };
        assert!(!party.to_ask(&none) && stated.to_ask(&none));
        // Nothing pulled yet: whether the realm has an agent is not known.
        assert!(party.to_ask(&Catalogue::default()));
        assert!(!Actors::default().to_ask(&Catalogue::default()));
    }
}
