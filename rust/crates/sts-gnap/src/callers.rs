// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who makes a request: the client instance or resource server a key or an
//! instance identifier belongs to, once the key has been proved, and what
//! this authorization server says it can do (`gnap/gnap_grants.ts`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_oauth::mtls::certificate_thumbprint;

use crate::application::{Application, KIND_CLIENT, KIND_RS};
use crate::grants::Grants;
use crate::keys::{self, Format, Method, PresentedKey, Resolved};
use crate::proof::{self, Body, MtlsTrust, Proving, Unspent, VerifiedKey};
use crate::refusal::Refusal;
use crate::service::{Event, Incoming, Seen, Service, TokenMint};
use crate::subject::{ASSERTION_FORMATS, SUB_ID_FORMATS};
use crate::{js, model, tokens};

const MAX_LOGO_URI: usize = 2_048;
const MAX_CREATED_NAME: usize = 48;

/// Which end of GNAP a caller is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Client,
    ResourceServer,
}

impl Kind {
    const fn entry(self) -> &'static str {
        match self {
            Kind::Client => KIND_CLIENT,
            Kind::ResourceServer => KIND_RS,
        }
    }

    /// The GNAP error of one that cannot be told.
    const fn invalid(self) -> &'static str {
        match self {
            Kind::Client => "invalid_client",
            Kind::ResourceServer => "invalid_resource_server",
        }
    }
}

/// A caller whose key has been proved. Nothing is granted, registered or
/// answered to anything less.
#[derive(Debug)]
pub struct Caller {
    pub app: Application,
    pub key: VerifiedKey,
    /// The instance identifier it named itself by.
    pub instance: Option<String>,
    /// Its entry was made just now.
    pub created: bool,
    pub display: Json,
    pub class_id: Option<String>,
    /// The class is the client's own word, and not its entry's.
    pub class_id_declared: bool,
    /// An instance of a registered class whose own key nobody registered.
    pub class_instance: bool,
}

/// What an instance identifier names.
struct Instance {
    app: Application,
    key: Option<Json>,
    dynamic: bool,
    class_instance: bool,
}

/// A caller placed under mutual TLS.
struct Placed {
    app: Option<Application>,
    key: PresentedKey,
    trust: MtlsTrust,
}

fn invalid(
    kind: Kind,
    code: sts_core::errors::ErrorCode,
    why: impl Into<String>,
) -> Refusal {
    Refusal::new(code, why).answered(kind.invalid()).status(401)
}

/// The entry's key, when it reads as one.
fn registered_key(app: &Application) -> Option<Json> {
    let raw = app.value("gnapKey")?;
    match serde_json::from_str(&raw) {
        Ok(key) => Some(key),
        Err(_) => {
            tracing::warn!(
                code = %codes::STS_GNAP_0652,
                application = app.identifier,
                "gnap: the application carries a gnapKey that is not a JSON \
                 key object"
            );
            None
        }
    }
}

fn unproved(kind: Kind, refusal: Refusal) -> Refusal {
    refusal.answered(kind.invalid()).status(401)
}

impl<S: Service, M: TokenMint> Grants<'_, S, M> {
    // -- what this server can do --------------------------------------------

    /// `defaultCapabilities()` and `capabilities()`: the members of the
    /// discovery document an authorization server's own record may change.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn capabilities(&self, server: &str) -> Map<String, Json> {
        let s = self.service.settings();
        let known = |set: &[String], all: &[&str]| -> Json {
            set.iter()
                .filter(|one| all.contains(&one.as_str()))
                .map(|one| json!(one))
                .collect()
        };
        let finish: Json = s
            .finish_methods
            .iter()
            .filter(|one| {
                *one == "redirect" || (*one == "push" && s.push.enabled)
            })
            .map(|one| json!(one))
            .collect();
        let defaults: Map<String, Json> = [
            (
                "interaction_start_modes_supported",
                known(
                    &s.interaction_start_modes,
                    &model::registry_values("start-modes"),
                ),
            ),
            ("interaction_finish_methods_supported", finish),
            (
                "key_proofs_supported",
                s.key_proofs
                    .iter()
                    .filter(|one| Method::named(one).is_some())
                    .map(|one| json!(one))
                    .collect(),
            ),
            (
                "sub_id_formats_supported",
                known(&s.sub_id_formats, &SUB_ID_FORMATS),
            ),
            (
                "assertion_formats_supported",
                known(&s.assertion_formats, &ASSERTION_FORMATS),
            ),
            ("key_rotation_supported", json!(s.key_rotation)),
            (
                "token_formats_supported",
                known(&s.token_formats, &tokens::FORMATS),
            ),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect();
        let names: Vec<String> = defaults.keys().cloned().collect();
        let merged = self.service.capabilities_of(server, defaults);
        names
            .into_iter()
            .filter_map(|name| {
                let value = merged.get(&name)?.clone();
                Some((name, value))
            })
            .collect()
    }

    /// `capabilityList()`: a member's values, or `None` when the document
    /// does not carry it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn capability(&self, server: &str, name: &str) -> Option<Vec<String>> {
        match self.capabilities(server).get(name)? {
            Json::Array(list) => Some(list.iter().map(js::string).collect()),
            one => Some(vec![js::string(one)]),
        }
    }

    /// Whether a value is among a member's; a member that is not there
    /// limits nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn offers(&self, server: &str, name: &str, value: &str) -> bool {
        self.capability(server, name)
            .is_none_or(|list| list.iter().any(|one| one == value))
    }

    // -- the applications ---------------------------------------------------

    /// `gnapApplications()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn applications(&self) -> Vec<Application> {
        self.service
            .applications()
            .into_iter()
            .filter(Application::is_gnap)
            .collect()
    }

    /// Read a key that names itself, and stands for nothing yet.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn describe(&self, key: &Json) -> Result<PresentedKey, Refusal> {
        let resolved = keys::reference_of(key)
            .and_then(|reference| self.resolve_reference(reference))
            .map(|(resolved, _)| resolved);
        keys::describe(key, resolved, self.service.certificate_rules())
    }

    fn registered_identity(&self, app: &Application) -> Option<String> {
        let key = registered_key(app)?;
        // An entry's key stands on its own: no reference is followed.
        keys::describe(&key, None, self.service.certificate_rules())
            .ok()
            .map(|described| described.identity)
    }

    fn names_identity(&self, app: &Application, identity: &str) -> bool {
        self.registered_identity(app).as_deref() == Some(identity)
            || app.value("gnapKeyIdentity").as_deref() == Some(identity)
    }

    fn by_identity(&self, identity: &str) -> Option<Application> {
        self.applications()
            .into_iter()
            .find(|app| self.names_identity(app, identity))
    }

    /// `unregisteredCaller()`.
    fn registered(&self, app: &Application, kind: Kind) -> Result<(), Refusal> {
        if self.service.settings().issues_to_unregistered
            || !app.registered_by.is_empty()
        {
            return Ok(());
        }
        Err(invalid(
            kind,
            codes::STS_GNAP_0902,
            format!(
                "the application \"{}\" this key or instance belongs to is \
                 not registered with this authorization server; in product \
                 mode an application must be registered (the console, \
                 /admin-api, RFC 7591 or an LDAP add under ou=applications) \
                 before it can make requests, and one created on first sight \
                 is not (RFC 9635 section 2.3.3).",
                app.identifier
            ),
        ))
    }

    fn by_instance(&self, id: &str) -> Option<Instance> {
        if let Some(row) = self.store.instance(id) {
            let app = self.service.application(row["identifier"].as_str()?)?;
            let class_instance = js::truthy(&row["classInstance"]);
            if class_instance && !self.service.settings().unregistered_instances
            {
                return None;
            }
            return Some(Instance {
                app,
                key: Some(row["key"].clone()).filter(js::truthy),
                dynamic: true,
                class_instance,
            });
        }
        let app = self
            .applications()
            .into_iter()
            .find(|app| app.value("gnapInstanceId").as_deref() == Some(id))?;
        Some(Instance {
            key: registered_key(&app),
            app,
            dynamic: false,
            class_instance: false,
        })
    }

    /// `resolveKeyReference()`: the key a reference stands for, and whose it
    /// is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn resolve_reference(
        &self,
        reference: &str,
    ) -> Option<(Resolved, Application)> {
        let app = self.applications().into_iter().find(|app| {
            app.value("gnapKeyReference").as_deref() == Some(reference)
        })?;
        if app.value("gnapSymmetricKey").is_some() {
            // One too short to be a key, or that cannot be opened, is none.
            let secret = self
                .service
                .symmetric_key(&app)
                .filter(|secret| secret.len() >= 32)?;
            let text = |name: &str, other: &str| {
                app.value(name).unwrap_or_else(|| other.to_string())
            };
            let resolved = Resolved::Secret {
                secret,
                alg: Some(text("gnapSymmetricAlg", "HS256")),
                proof: Some(json!(text("gnapKeyProof", "httpsig"))),
            };
            return Some((resolved, app));
        }
        let key = registered_key(&app)?;
        Some((Resolved::Key(key), app))
    }

    /// `mtlsTrustOf()`: a PKI where the realm or the entry asks for one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mtls_trust(&self, app: Option<&Application>) -> MtlsTrust {
        let asked = app
            .and_then(|app| app.value("gnapMtlsTrust"))
            .unwrap_or_default();
        if self.service.settings().mtls_trust == MtlsTrust::Pki
            || asked.trim().eq_ignore_ascii_case("pki")
        {
            MtlsTrust::Pki
        } else {
            MtlsTrust::SelfSigned
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn mtls_trust_of(&self, identifier: &str) -> MtlsTrust {
        self.mtls_trust(self.service.application(identifier).as_ref())
    }

    fn binding(
        &self,
        incoming: &Incoming,
        app: Option<&Application>,
    ) -> Result<proof::Mapping, Refusal> {
        let subjects = app
            .map(|app| self.service.certificate_subjects(app))
            .unwrap_or_default();
        proof::certificate_binding(
            incoming.peer,
            app.map(|app| app.identifier.as_str()),
            &subjects,
            self.service.certificate_rules(),
        )
    }

    fn by_certificate(&self, incoming: &Incoming) -> Option<Application> {
        if let Some(issued) = incoming.peer.and_then(|p| p.issued.as_ref()) {
            return (issued.accepted && issued.kind == "application")
                .then(|| self.service.application(&issued.username))
                .flatten();
        }
        let mut matching = self
            .applications()
            .into_iter()
            .filter(|app| self.binding(incoming, Some(app)).is_ok());
        // One it could be is who it is; of two, neither.
        matching.next().filter(|_| matching.next().is_none())
    }

    fn place(
        &self,
        incoming: &Incoming,
        key: PresentedKey,
        app: Option<Application>,
        by_reference: bool,
    ) -> Placed {
        let mut found = app
            .or_else(|| {
                Some(self.resolve_reference(key.reference.as_ref()?)?.1)
            })
            .or_else(|| self.by_identity(&key.identity));
        let trust = self.mtls_trust(found.as_ref());
        if trust != MtlsTrust::Pki {
            return Placed {
                app: found,
                key,
                trust,
            };
        }
        found = found.or_else(|| self.by_certificate(incoming));
        let mut chosen = key;
        if let Some(peer) = incoming.peer.filter(|_| by_reference) {
            let presented = certificate_thumbprint(&peer.certificate);
            if chosen.thumbprint.as_deref() != Some(presented.as_str()) {
                let value = json!({
                    "proof": "mtls",
                    "cert": STANDARD.encode(&peer.certificate),
                });
                if let Ok(presented) = self.describe(&value) {
                    chosen = presented;
                }
            }
        }
        Placed {
            app: found,
            key: chosen,
            trust,
        }
    }

    /// `bindMtlsCaller()`: under a PKI the certificate has to be the
    /// application's, and not only the key's.
    fn bind(
        &self,
        incoming: &Incoming,
        app: Option<&Application>,
        identity: &str,
    ) -> Result<(), Refusal> {
        self.binding(incoming, app)?;
        if let Some(app) = app.filter(|app| !self.names_identity(app, identity))
        {
            self.service.seen(&Seen {
                identifier: &app.identifier,
                fields: vec![("gnapKeyIdentity", identity.to_string())],
                ..Seen::default()
            });
        }
        Ok(())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn count(&self, application: &str, what: &str, detail: Json) {
        self.service.tell(Event::Count {
            application,
            what,
            detail,
        });
    }

    /// Check a request's proof. What it answers has not been claimed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn prove(
        &self,
        incoming: &Incoming,
        body: &Body,
        key: PresentedKey,
        token: Option<&str>,
        trust: MtlsTrust,
    ) -> Result<Unspent<VerifiedKey>, Refusal> {
        proof::verify(&self.proving(incoming, body, token, trust), key)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn proving<'p>(
        &'p self,
        incoming: &'p Incoming<'p>,
        body: &'p Body,
        access_token: Option<&'p str>,
        mtls_trust: MtlsTrust,
    ) -> Proving<'p> {
        Proving {
            request: incoming.request,
            body,
            peer: incoming.peer,
            access_token,
            mtls_trust,
            now: self.service.now(),
            max_age_s: proof::max_age_s(
                self.service.settings().signature_max_age_s,
            ),
            policy: self.service.signature_policy(),
            rules: self.service.certificate_rules(),
        }
    }

    /// `identifyCaller()`: prove the key a request names, and find whose it
    /// is. `member` is `client`, or `resource_server`, as it was read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn identify(
        &self,
        incoming: &Incoming<'_>,
        body: &Body,
        member: &Json,
        kind: Kind,
    ) -> Result<Caller, Refusal> {
        let mut app = None;
        let mut class_instance = false;
        let instance = member["reference"].as_str().map(str::to_string);
        let described = match &instance {
            None => self.describe(&member["key"]),
            Some(id) => {
                let found = self.by_instance(id).ok_or_else(|| {
                    invalid(
                        kind,
                        codes::STS_GNAP_0080,
                        "the instance identifier is not one this \
                         authorization server knows (RFC 9635 section 2.3.1).",
                    )
                })?;
                self.registered(&found.app, kind)?;
                class_instance = found.class_instance;
                if found.dynamic {
                    self.store.touch_instance(id);
                }
                let key = found.key.or_else(|| {
                    found.app.value("gnapKeyReference").map(Json::from)
                });
                let described = match key {
                    Some(key) => self.describe(&key),
                    None => Err(Refusal::new(
                        codes::STS_GNAP_0081,
                        format!(
                            "the application \"{}\" has no key registered to \
                             verify its requests with.",
                            found.app.identifier
                        ),
                    )
                    .answered("invalid_client")),
                };
                app = Some(found.app);
                described
            }
        };
        let mut key = described.map_err(|refusal| {
            let error = if refusal.gnap_error == "invalid_client" {
                kind.invalid()
            } else {
                refusal.gnap_error
            };
            refusal.answered(error).status(401)
        })?;
        let mut trust = MtlsTrust::SelfSigned;
        if key.proof.method == Method::Mtls {
            let by_reference = instance.is_some() || key.reference.is_some();
            let placed = self.place(incoming, key, app, by_reference);
            app = placed.app;
            key = placed.key;
            trust = placed.trust;
        }
        let failed = |app: Option<&Application>, refusal: Refusal| {
            let name = app.map_or("(unidentified)", |a| &a.identifier);
            let detail = json!({ "gnapError": kind.invalid() });
            self.count(name, "proof.failed", detail);
            unproved(kind, refusal)
        };
        let mutual = key.proof.method == Method::Mtls;
        let verified = match self.prove(incoming, body, key, None, trust) {
            Ok(unspent) => unspent.spend(self.service).await,
            Err(refusal) => Err(refusal),
        };
        let key = verified.map_err(|e| failed(app.as_ref(), e))?;

        // From here on the key is proved, and only now is it looked up.
        if app.is_none() {
            app = key
                .key()
                .reference
                .as_ref()
                .and_then(|reference| self.resolve_reference(reference))
                .map(|(_, app)| app);
        }
        let app = app.or_else(|| self.by_identity(&key.key().identity));
        let class = member["classId"].as_str().filter(|c| !c.is_empty());
        let app = match (app, class) {
            (None, Some(class)) if kind == Kind::Client => {
                match self.class_instance_of(class) {
                    Ok(Some(found)) => {
                        class_instance = true;
                        Some(found)
                    }
                    Err(why) if !self.service.settings().auto_creates => {
                        return Err(invalid(
                            Kind::Client,
                            codes::STS_GNAP_0906,
                            format!(
                                "this key is not registered with this \
                                 authorization server, and the class_id \
                                 \"{class}\" {why} (RFC 9635 sections 2.3 \
                                 and 2.3.3)."
                            ),
                        ));
                    }
                    _ => None,
                }
            }
            (app, _) => app,
        };
        if let Some(app) = &app {
            self.registered(app, kind)?;
        }
        if mutual && trust == MtlsTrust::Pki {
            self.bind(incoming, app.as_ref(), &key.key().identity)
                .map_err(|e| failed(app.as_ref(), e))?;
        }
        let created = app.is_none();
        let app = match app {
            Some(app) => {
                self.service.seen(&Seen {
                    identifier: &app.identifier,
                    kind: Some(kind.entry()),
                    ..Seen::default()
                });
                app
            }
            None => self.create_entry(key.key(), kind)?,
        };
        let own_class = app.value("gnapClassId");
        Ok(Caller {
            display: display_of(&app, &member["display"]),
            class_id_declared: own_class.is_none() && class.is_some(),
            class_id: own_class.or_else(|| class.map(str::to_string)),
            app,
            key,
            instance,
            created,
            class_instance,
        })
    }

    fn create_entry(
        &self,
        key: &PresentedKey,
        kind: Kind,
    ) -> Result<Application, Refusal> {
        if !self.service.settings().auto_creates {
            return Err(invalid(
                kind,
                codes::STS_GNAP_0082,
                "this key is not registered with this authorization server, \
                 and in product mode an application must be provisioned \
                 before it can make requests (RFC 9635 section 2.3.3).",
            ));
        }
        let name: String = format!("gnap-{}", key.identity)
            .chars()
            .map(|c| match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '-' => c,
                _ => '-',
            })
            .take("gnap-".len() + MAX_CREATED_NAME)
            .collect();
        self.service.seen(&Seen {
            identifier: &name,
            kind: Some(kind.entry()),
            fields: vec![
                ("gnapKey", js::stringify(&key.value)),
                ("gnapKeyIdentity", key.identity.clone()),
            ],
            note: Some(
                "Created on first sight of a proved GNAP key (development \
                 mode).",
            ),
            ..Seen::default()
        });
        self.service.application(&name).ok_or_else(|| {
            invalid(
                Kind::Client,
                codes::STS_GNAP_0083,
                "the application entry for this key could not be created.",
            )
        })
    }

    /// `classInstanceOf()`: the registered client a key nobody registered
    /// may be an instance of, `None` where the realm serves none, or why it
    /// is not one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn class_instance_of(
        &self,
        class: &str,
    ) -> Result<Option<Application>, &'static str> {
        let settings = self.service.settings();
        if !settings.unregistered_instances {
            return Ok(None);
        }
        let app = self
            .service
            .application(class)
            .filter(Application::is_gnap)
            .ok_or("names no GNAP client application in this realm")?;
        let is = |kind: &str| app.kinds.iter().any(|k| k == kind);
        if is(KIND_RS) && !is(KIND_CLIENT) {
            return Err("names a GNAP resource server, not a client");
        }
        if !settings.issues_to_unregistered && app.registered_by.is_empty() {
            return Err("names an application nobody registered");
        }
        if app.finish_uris.is_empty() {
            return Err("names an application with no registered \
                        gnapFinishUri, the address that makes serving an \
                        unregistered key safe");
        }
        Ok(Some(app))
    }

    /// Whether a key's reference counts as an instance identifier already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn is_reference(key: &PresentedKey) -> bool {
        key.format == Format::Reference
    }
}

/// `displayOf()`: what a page calls the client, and which of it is only the
/// client's own word.
fn display_of(app: &Application, asked: &Json) -> Json {
    let mut declared: Vec<&str> = Vec::new();
    let mut choose = |held: String, name: &'static str| {
        let said = js::or_empty(asked.get(name));
        let short = name != "logoUri" || js::len(&said) < MAX_LOGO_URI;
        if held.is_empty() && !said.is_empty() && short {
            declared.push(name);
            said
        } else {
            held
        }
    };
    let own = Some(app.name.clone()).filter(|name| *name != app.identifier);
    let field = |name: &str| app.value(name).unwrap_or_default();
    let name = choose(own.unwrap_or_default(), "name");
    let uri = choose(field("gnapDisplayUri"), "uri");
    let logo = choose(field("gnapLogoUri"), "logoUri");
    let or_null = |text: String| match text.as_str() {
        "" => Json::Null,
        _ => Json::from(text),
    };
    json!({
        "name": if name.is_empty() { app.identifier.clone() } else { name },
        "uri": or_null(uri),
        "logoUri": or_null(logo),
        "declared": declared,
    })
}
