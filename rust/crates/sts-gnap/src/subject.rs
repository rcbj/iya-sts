// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who a grant is about (`gnap/gnap_subject.ts`): the person a request
//! names, and the subject identifiers and assertions a client is told of
//! the resource owner (RFC 9635 sections 2.2, 2.4 and 3.4).

use std::future::Future;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_pki::foreign::node_base64;
use url::Url;

use crate::js;
use crate::refusal::Refusal;
use crate::store::{list, Store, StorePorts};

/// The subject identifier formats this service can write.
pub const SUB_ID_FORMATS: [&str; 7] = [
    "opaque",
    "iss_sub",
    "email",
    "account",
    "uri",
    "phone_number",
    "aliases",
];
/// The assertion formats it can write and read.
pub const ASSERTION_FORMATS: [&str; 2] = ["id_token", "saml2"];

/// What the directory knows of a person.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    /// The subject identifier, `urn:uuid:…`.
    pub sub: Option<String>,
    pub email: Option<String>,
    pub telephone: Option<String>,
}

/// An assertion of this realm whose signature verified.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SamlRead {
    pub name: Option<String>,
    pub audiences: Vec<String>,
}

/// The sign-in an assertion is issued for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Release {
    pub username: String,
    /// The client instance the assertion is for.
    pub client: String,
    pub issuer: String,
    /// The realm's own base address.
    pub base: String,
    pub auth_time: Option<i64>,
    pub amr: Json,
    pub acr: Json,
    pub session: Option<String>,
    pub grant: String,
}

/// What the rules here need of the service.
pub trait SubjectPorts: Send + Sync {
    /// `subjectForName()`: the subject identifier of a name in the
    /// directory.
    fn subject_for_name(&self, name: &str) -> Option<String>;
    /// `nameForSubject()`.
    fn name_for_subject(&self, subject: &str) -> Option<String>;
    /// The person as the directory describes them.
    fn person(&self, username: &str) -> Person;
    /// `gnapSectorOf(client)`: `sector:…` or `client:…`.
    fn sector_of(&self, client: &str) -> String;
    /// `gnapOpaqueFor()`: the identifier of a person in a sector, the same
    /// every time and one nobody can work out.
    fn opaque_for(&self, sector: &str, subject: &str) -> String;
    /// `subjectFor()`: the `sub` a client is told.
    fn client_subject(
        &self,
        client: &str,
        subject: &str,
        session: Option<&str>,
    ) -> Option<String>;
    /// The claims of a JWS this realm signed with RS256, once its
    /// signature has verified.
    fn verify_own_id_token(&self, token: &str) -> Option<Map<String, Json>>;
    /// The `<Assertion>` this realm signed, once its signature has
    /// verified, read from the element that was signed.
    fn verify_own_assertion(&self, xml: &str) -> Option<SamlRead>;
    /// `mode.expiredAssertionGraceS()`.
    fn assertion_grace_s(&self) -> i64;
    /// Sign an ID Token about the resource owner: CPU work, awaited.
    fn id_token(
        &self,
        release: &Release,
    ) -> impl Future<Output = Result<String, String>> + Send;
    /// Sign a SAML 2.0 assertion about them, good for so many minutes: CPU
    /// work, awaited.
    fn saml_assertion(
        &self,
        release: &Release,
        minutes: i64,
    ) -> impl Future<Output = Result<String, String>> + Send;
}

/// Who presents the user information, and to which issuer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Presenter {
    pub client: String,
    /// The names the client goes by in an audience.
    pub names: Vec<String>,
    pub issuer: String,
}

/// The person a request names.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Named {
    pub username: Option<String>,
    /// An assertion this realm signed named them; otherwise they are only a
    /// hint.
    pub verified: bool,
    pub may_act: Option<Json>,
}

/// `normaliseName()`.
// A hot path, one string: no span.
pub fn normal_name(name: &str) -> String {
    name.trim().to_lowercase()
}

/// An assertion that verified.
#[derive(Debug, Clone, Default, PartialEq)]
struct Read {
    name: Option<String>,
    sub: Option<String>,
    audiences: Vec<String>,
    may_act: Option<Json>,
}

/// The rules over the service's ports.
pub struct Subjects<'a, P> {
    ports: &'a P,
    store: Store<'a, P>,
}

fn refuse<T>(code: sts_core::errors::ErrorCode, why: &str) -> Outcome<T> {
    Err(Refusal::new(code, why).answered("unknown_user"))
}

type Outcome<T> = Result<T, Refusal>;

impl<'a, P: SubjectPorts + StorePorts> Subjects<'a, P> {
    /// The rules over these ports.
    // A hot path that only borrows its argument: no span.
    pub fn new(ports: &'a P) -> Self {
        Subjects {
            ports,
            store: Store::new(ports),
        }
    }

    fn opaque_id(&self, username: &str, client: &str) -> String {
        let name = normal_name(username);
        let subject = self.ports.subject_for_name(username);
        let sector = self.ports.sector_of(client);
        let id = self
            .ports
            .opaque_for(&sector, subject.as_deref().unwrap_or(&name));
        let mut row = json!({
            "username": name, "client": client, "sector": sector,
        });
        if let Some(subject) = subject {
            row["sub"] = json!(subject);
        }
        self.store.put_user_ref(&id, row);
        id
    }

    /// The person a reference this service issued is about, when it was
    /// issued to this client or to another of its sector.
    fn by_reference(&self, reference: &str, client: &str) -> Option<String> {
        let row = self.store.user_by_ref(reference)?;
        let of = row["client"].as_str().filter(|c| !c.is_empty())?;
        let sector = js::or_empty(row.get("sector"));
        let shared = || {
            sector.starts_with("sector:")
                && self.ports.sector_of(client) == sector
        };
        if client.is_empty() || (of != client && !shared()) {
            return None;
        }
        match row["sub"].as_str().filter(|s| !s.is_empty()) {
            Some(sub) => {
                self.ports.name_for_subject(sub).map(|n| normal_name(&n))
            }
            None => row["username"].as_str().map(str::to_string),
        }
    }

    /// `subIdsFor()`: the resource owner in the formats asked for that this
    /// service has a value of.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sub_ids(
        &self,
        username: &str,
        formats: &[String],
        client: &str,
        issuer: &str,
        session: Option<&str>,
    ) -> Vec<Json> {
        let person = self.ports.person(username);
        let sub = person.sub.as_deref().and_then(|sub| {
            if client.is_empty() {
                Some(sub.to_string())
            } else {
                self.ports.client_subject(client, sub, session)
            }
        });
        let telephone = person.telephone.as_deref().and_then(e164);
        let one = |format: &str| {
            match format {
            "opaque" => Some(json!({
                "format": "opaque", "id": self.opaque_id(username, client),
            })),
            "iss_sub" => sub.as_ref().map(|sub| {
                json!({ "format": "iss_sub", "iss": issuer, "sub": sub })
            }),
            "email" => person
                .email
                .as_ref()
                .filter(|e| !e.is_empty())
                .map(|e| json!({ "format": "email", "email": e })),
            "account" => host_of(issuer).map(|host| {
                let name = normal_name(username);
                json!({
                    "format": "account", "uri": format!("acct:{name}@{host}"),
                })
            }),
            // Only the identifier the client is told anyway.
            "uri" => person
                .sub
                .as_ref()
                .filter(|own| sub.as_ref() == Some(own))
                .map(|own| json!({ "format": "uri", "uri": own })),
            "phone_number" => telephone.as_ref().map(|number| {
                json!({ "format": "phone_number", "phone_number": number })
            }),
            _ => None,
        }
        };
        formats
            .iter()
            .filter_map(|format| {
                if format == "aliases" {
                    let all: Vec<Json> = ["opaque", "iss_sub", "email"]
                        .into_iter()
                        .filter_map(one)
                        .collect();
                    return Some(json!({
                        "format": "aliases", "identifiers": all,
                    }));
                }
                one(format)
            })
            .collect()
    }

    /// `assertionsFor()`: each signed on its own, awaited.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn assertions(
        &self,
        release: &Release,
        formats: &[String],
        token_lifetime_s: i64,
    ) -> Result<Vec<Json>, Refusal> {
        let seconds = if token_lifetime_s == 0 {
            3600
        } else {
            token_lifetime_s
        };
        let minutes = ((seconds as f64 / 60.0).round() as i64).max(1);
        let mut out = Vec::new();
        for format in formats {
            let value = match format.as_str() {
                "id_token" => self.ports.id_token(release).await,
                "saml2" => self
                    .ports
                    .saml_assertion(release, minutes)
                    .await
                    .map(|xml| URL_SAFE_NO_PAD.encode(xml)),
                _ => continue,
            }
            .map_err(Refusal::failed)?;
            out.push(json!({ "format": format, "value": value }));
        }
        Ok(out)
    }

    /// `resolveUser()`: the person the request's `user` names, and whether
    /// this realm vouches that they signed in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resolve(
        &self,
        user: &Json,
        presenter: &Presenter,
    ) -> Outcome<Named> {
        if !js::truthy(user) {
            return Ok(Named::default());
        }
        if let Some(reference) =
            user["reference"].as_str().filter(|r| !r.is_empty())
        {
            return match self.by_reference(reference, &presenter.client) {
                Some(name) if !name.is_empty() => Ok(Named {
                    username: Some(name),
                    ..Named::default()
                }),
                _ => refuse(
                    codes::STS_GNAP_0070,
                    "the user reference is not one this authorization server \
                     issued (RFC 9635 section 2.4.1).",
                ),
            };
        }
        let mut names: Vec<String> = Vec::new();
        let mut out = Named::default();
        let mut elsewhere = false;
        let assertions = list(&user["assertions"]);
        for assertion in assertions {
            let Some(read) = self.verified(assertion, presenter) else {
                continue;
            };
            if !read.audiences.iter().any(|a| presenter.names.contains(a)) {
                elsewhere = true;
                continue;
            }
            let name = read
                .name
                .or_else(|| self.ports.name_for_subject(read.sub.as_deref()?));
            if let Some(name) = name.filter(|n| !n.is_empty()) {
                names.push(normal_name(&name));
                out.verified = true;
                out.may_act = out.may_act.or(read.may_act);
            }
        }
        if !assertions.is_empty() && !out.verified {
            return if elsewhere {
                refuse(
                    codes::STS_GNAP_0073,
                    "the user assertion was issued to another client, and \
                     only the client it was issued to may present it (RFC \
                     9635 sections 2.4 and 11.13).",
                )
            } else {
                refuse(
                    codes::STS_GNAP_0071,
                    "none of the presented user assertions is one this \
                     authorization server issued and can verify (RFC 9635 \
                     sections 2.4 and 11.30).",
                )
            };
        }
        names.extend(
            list(&user["subIds"])
                .iter()
                .filter_map(|one| self.by_sub_id(one, presenter)),
        );
        out.username = names.first().cloned();
        if names.iter().any(|one| Some(one) != out.username.as_ref()) {
            return Err(Refusal::new(
                codes::STS_GNAP_0072,
                "the user identifiers and assertions name more than one \
                 person (RFC 9635 section 2.2).",
            ));
        }
        Ok(out)
    }

    fn by_sub_id(&self, id: &Json, presenter: &Presenter) -> Option<String> {
        let text = |name: &str| js::string_of(id.get(name));
        let of_subject = |sub: &str| {
            self.ports
                .name_for_subject(sub)
                .filter(|n| !n.is_empty())
                .map(|n| normal_name(&n))
        };
        let named = match id["format"].as_str()? {
            "opaque" => {
                self.by_reference(id["id"].as_str()?, &presenter.client)
            }
            "iss_sub" if id["iss"] == presenter.issuer.as_str() => {
                of_subject(id["sub"].as_str()?)
            }
            "uri" => of_subject(id["uri"].as_str()?),
            "account" => text("uri")
                .strip_prefix("acct:")
                .and_then(|rest| rest.split_once('@'))
                .map(|(name, _)| normal_name(name)),
            "email" => text("email").split('@').next().map(normal_name),
            "aliases" => list(&id["identifiers"])
                .iter()
                .find_map(|one| self.by_sub_id(one, presenter)),
            _ => None,
        };
        named.filter(|name| !name.is_empty())
    }

    /// `verifiedAssertion()`: an assertion this realm signed and that is
    /// not too old. Who it was issued to is the caller's to check.
    fn verified(
        &self,
        assertion: &Json,
        presenter: &Presenter,
    ) -> Option<Read> {
        let value = js::or_empty(assertion.get("value"));
        match assertion["format"].as_str()? {
            "id_token" => {
                let claims = self.ports.verify_own_id_token(&value)?;
                self.id_token_read(&claims, presenter)
            }
            "saml2" => {
                let xml =
                    String::from_utf8_lossy(&node_base64(&value)).into_owned();
                let read = self.ports.verify_own_assertion(&xml)?;
                Some(Read {
                    name: read.name.filter(|n| !n.is_empty()),
                    audiences: read.audiences,
                    ..Read::default()
                })
            }
            _ => None,
        }
    }

    fn id_token_read(
        &self,
        claims: &Map<String, Json>,
        presenter: &Presenter,
    ) -> Option<Read> {
        // An access token of this realm carries `typ`; it is no assertion.
        if claims.contains_key("typ")
            || claims.get("iss")?.as_str()? != presenter.issuer
        {
            return None;
        }
        let sub = claims.get("sub")?.as_str().filter(|s| !s.is_empty())?;
        if let Some(exp) = claims.get("exp").filter(|v| js::truthy(v)) {
            let until = exp.as_f64()? + self.ports.assertion_grace_s() as f64;
            if until < self.ports.now() as f64 {
                return None;
            }
        }
        let name = match claims.get("preferred_username") {
            None | Some(Json::Null) => None,
            Some(name) => Some(name.as_str()?),
        };
        let audiences = match claims.get("aud")? {
            Json::Array(all) => all.iter().map(js::string).collect(),
            one if js::truthy(one) => vec![js::string(one)],
            _ => return None,
        };
        Some(Read {
            name: name.filter(|n| !n.is_empty()).map(str::to_string),
            sub: Some(sub.to_string()),
            audiences,
            may_act: claims.get("may_act").filter(|m| m.is_object()).cloned(),
        })
    }
}

/// The host of an issuer, with its port when it is not the scheme's.
fn host_of(issuer: &str) -> Option<String> {
    let url = Url::parse(issuer).ok()?;
    let host = url.host_str().filter(|h| !h.is_empty())?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// A telephone number as E.164, when it is one with its spaces out.
fn e164(text: &str) -> Option<String> {
    let number: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let digits = number.strip_prefix('+')?;
    ((2..=15).contains(&digits.len())
        && !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit()))
    .then_some(number)
}
