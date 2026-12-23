// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH REVOCATION ENDS AN OAUTH GRANT (`oauth-oidc/oauth_grant_signals.ts`):
//! CAEP's `session-revoked` is about the grant, a session the person gave a
//! client, and never about one token of it.
//!
//! A refresh token revoked ends its grant, and so does an access token whose
//! grant holds no refresh token. An access token beside a live refresh token
//! does not (RFC 7009 section 2.1), nor does a refresh token retired by its
//! successor. A client's own grant (`client_credentials`) is told of under
//! the application.
//!
//! The one register of revocations asks this of every token newly revoked, so
//! no door reports and none can forget to. Who ended it is what the door
//! says, never read out of its words.

use std::sync::Arc;

use serde_json::Value as Json;

/// What a door says of its act (`how`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Act<'a> {
    /// CAEP's initiating entity; empty for a door that says nothing.
    pub entity: &'a str,
    /// The token's successor carries the grant on.
    pub superseded: bool,
    /// The credential was used twice, and how.
    pub replay: &'a str,
}

impl<'a> Act<'a> {
    /// An act of the person, of an administrator or of this service's policy.
    pub const fn by(entity: &'a str) -> Act<'a> {
        Act {
            entity,
            superseded: false,
            replay: "",
        }
    }

    /// A token retired by the one that takes its place.
    pub const fn superseded() -> Act<'a> {
        Act {
            entity: "",
            superseded: true,
            replay: "",
        }
    }

    /// A credential presented twice, which this service's policy ends.
    pub const fn replayed(replay: &'a str) -> Act<'a> {
        Act {
            entity: "policy",
            superseded: false,
            replay,
        }
    }
}

/// A grant that ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndedGrant {
    pub grant_id: String,
    /// Whose it was; empty for an application's own.
    pub username: String,
    pub sub: String,
    /// The application whose own grant it was; empty for a person's.
    pub application: String,
    pub client_id: String,
    pub via: String,
    pub entity: String,
    pub replay: String,
}

/// Who is told of a grant that ended, in the ambient realm.
pub type GrantObserver = Arc<dyn Fn(EndedGrant) + Send + Sync>;

const ENTITIES: [&str; 4] = ["admin", "user", "policy", "system"];

/// `observe(record, via, how)`: the grant a revoked token ends, if it does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ended_by(record: &Json, via: &str, act: Act<'_>) -> Option<EndedGrant> {
    let text = |name: &str| crate::js::string_of(record.get(name));
    let either = |names: &[&str]| {
        let mut found = names.iter().map(|n| text(n));
        found.find(|one| !one.is_empty()).unwrap_or_default()
    };
    let refreshed = match text("kind").as_str() {
        "refresh_token" => false,
        "access_token" => record["grantRefresh"] == Json::Bool(true),
        _ => return None,
    };
    if act.superseded || refreshed {
        return None;
    }
    let own = text("grant") == "client_credentials";
    let application = if own {
        either(&["client_id", "username"])
    } else {
        String::new()
    };
    let (username, sub) = if application.is_empty() {
        (text("username"), text("sub"))
    } else {
        Default::default()
    };
    if username.is_empty() && application.is_empty() {
        return None;
    }
    let client = text("client_id");
    let known = ENTITIES.contains(&act.entity);
    Some(EndedGrant {
        grant_id: either(&["grantId", "setId", "jti"]),
        username,
        sub,
        client_id: if client.is_empty() {
            application.clone()
        } else {
            client
        },
        application,
        via: if via.is_empty() { "unstated" } else { via }.to_string(),
        entity: if known { act.entity } else { "system" }.to_string(),
        replay: act.replay.to_string(),
    })
}

impl EndedGrant {
    /// The subject's `session`, which cannot be read as a sign-on session's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn session(&self) -> String {
        format!("oauth-grant:{}", self.grant_id)
    }

    /// For the administrators of a receiver.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reason_admin(&self) -> String {
        let of = if self.application.is_empty() {
            &self.username
        } else {
            "itself (client_credentials)"
        };
        format!(
            "An OAuth 2.0 grant of \"{}\" for {of} was revoked: {}.",
            self.client_id, self.via
        )
    }

    /// `reasonUser(one)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reason_user(&self) -> String {
        if !self.application.is_empty() {
            return "An access token issued to this application for itself \
                    was revoked."
                .to_string();
        }
        let app = if self.client_id.is_empty() {
            "an application".to_string()
        } else {
            format!("\"{}\"", self.client_id)
        };
        if !self.replay.is_empty() {
            return format!(
                "The access you gave {app} was ended because its credentials \
                 were used twice, which means a copy of them may be in \
                 somebody else's hands."
            );
        }
        match self.entity.as_str() {
            "admin" => {
                format!("An administrator revoked the access you gave {app}.")
            }
            "policy" => format!(
                "The access you gave {app} was ended by this service's policy."
            ),
            _ => format!("The access you gave {app} was revoked."),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use serde_json::json;

    use super::*;

    fn token(kind: &str, more: Json) -> Json {
        let mut out = json!({ "jti": "a-jti", "kind": kind, "client_id": "c",
            "username": "dora", "sub": "urn:uuid:1", "grantId": "g",
            "grant": "authorization_code" });
        for (name, value) in more.as_object().unwrap() {
            out[name] = value.clone();
        }
        out
    }

    #[test]
    fn only_what_nothing_can_renew_ends_a_grant() {
        let user = Act::by("user");
        let ends = |kind: &str, more: Json, act: Act<'_>| {
            ended_by(&token(kind, more), "a door", act)
        };
        let refresh = ends("refresh_token", json!({}), user).unwrap();
        assert_eq!(refresh.session(), "oauth-grant:g");
        assert_eq!(refresh.entity, "user");
        assert!(ends("access_token", json!({}), user).is_some());
        let beside = json!({ "grantRefresh": true });
        assert_eq!(ends("access_token", beside, user), None);
        assert_eq!(ends("refresh_token", json!({}), Act::superseded()), None);
        for kind in ["id_token", "gnap_access_token", ""] {
            assert_eq!(ends(kind, json!({}), user), None);
        }
        let nobody = json!({ "username": "" });
        assert_eq!(ends("refresh_token", nobody, user), None);
    }

    #[test]
    fn a_grant_says_whose_it_was_and_who_ended_it() {
        let own = json!({ "grant": "client_credentials", "grantId": "",
                          "username": "c" });
        let own = token("access_token", own);
        let own = ended_by(&own, "", Act::by("somebody")).unwrap();
        assert_eq!(
            (own.application.as_str(), own.entity.as_str()),
            ("c", "system")
        );
        assert!(own.username.is_empty() && own.sub.is_empty());
        assert_eq!(own.grant_id, "a-jti");
        assert!(own.reason_admin().ends_with("revoked: unstated."));
        let twice = Act::replayed("refresh-token-replay");
        let twice = ended_by(&token("refresh_token", json!({})), "x", twice);
        let twice = twice.unwrap();
        assert_eq!(twice.entity, "policy");
        assert!(twice.reason_user().contains("used twice"));
    }
}
