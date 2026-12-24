// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTER OF DEVICES IN THIS RUNTIME: `sts-devices` over the live
//! directory, its two stores, and what follows from an act on a device
//! ([`Follower`]).
//!
//! It is made before the sign-in service, which recognises devices, and
//! before the families; what it acts through is given to it later
//! ([`Register::joined_to`], [`Register::opened`]). Until then nothing is
//! served.
//!
//! **A READ IS OF THE LIVE DIRECTORY** and costs no more than the device
//! asked for; **a write is one act** (`Door::act`), and what follows from
//! it is done once it is written.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_credentials::js::string_or;
use sts_crypto::random;
use sts_devices::follow::{self, Bound, Ended, Follower, Signal, Step};
use sts_devices::index::DeviceIndex;
use sts_devices::model::{Device, Object};
use sts_devices::recognition::{
    self, Activity, Certificate, Evidence, Recognised,
};
use sts_devices::register::{self as reg, InTree, Live, Reader, Refused};
use sts_devices::requirement::{self, Latch};
use sts_directory::{Directory, EntryExt as _, LiveIndex};
use sts_pki::authority::Authority;
use sts_store::persistence::MemoryDirectory;

use crate::account_events::{Change, Signals};
use crate::admin_api::LiveDir;
use crate::family::Shared;
use crate::family_kerberos::basics::setting_json;

mod authorization;
pub(crate) mod cached;
mod certification;
pub(crate) mod enrolment;
mod one_key;

pub(crate) use authorization::Authorizing;
pub(crate) use certification::Certifier;
use one_key::{InAct, Keys};

const LAST_USE: &str = "when a device was last used is a note about the \
                        request, which does not wait for it";
const ENROLLED_OVER: [(&str, &str); 2] = [("est", "EST"), ("scep", "SCEP")];

/// What the register is made over.
pub(crate) struct Parts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub handles: Arc<StoreHandles>,
    pub live: Arc<MemoryDirectory>,
    pub index: Arc<LiveIndex>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub signals: Signals,
}

/// The register, one for the process.
pub(crate) struct Register {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
    live: Arc<MemoryDirectory>,
    index: Arc<LiveIndex>,
    found: Arc<DeviceIndex>,
    audit: Arc<sts_audit::AuditLog>,
    signals: Signals,
    events: RealmMap<Json>,
    requirement: RealmMap<Json>,
    pub activity: Activity,
    shared: OnceLock<Weak<Shared>>,
    authority: OnceLock<Arc<Authority>>,
    /// `devices.challenges`, which EST declares: its nonces are rows of it.
    challenges: OnceLock<RealmMap<Json>>,
    counters: OnceLock<cached::Counters>,
}

/// An act on the register, over a copy of the directory.
pub(crate) type Acting<'a> = reg::Register<'a>;

impl Register {
    /// Declares its stores, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: Parts) -> Arc<Register> {
        let store = |handle: &str, tombstone: bool| {
            let mut spec = StoreSpec::persisted(handle);
            spec.tombstone = tombstone;
            RealmMap::new(&parts.lifecycle, &parts.handles, spec)
        };
        Arc::new(Register {
            events: store("devices.events", true),
            requirement: store("devices.adminRequirement", false),
            found: DeviceIndex::new(parts.live.clone()),
            settings: parts.settings,
            mode: parts.mode,
            registry: parts.registry,
            live: parts.live,
            index: parts.index,
            audit: parts.audit,
            signals: parts.signals,
            activity: Activity::default(),
            shared: OnceLock::new(),
            authority: OnceLock::new(),
            challenges: OnceLock::new(),
            counters: OnceLock::new(),
        })
    }

    /// What it acts through, once the families are declared.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn joined_to(&self, shared: &Arc<Shared>) {
        if self.shared.set(Arc::downgrade(shared)).is_err() {
            tracing::debug!("devices: the register was joined already.");
        }
    }

    /// The certificate authority has started.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opened(
        &self,
        authority: &Arc<Authority>,
        challenges: &RealmMap<Json>,
    ) {
        if self.authority.set(authority.clone()).is_err()
            || self.challenges.set(challenges.clone()).is_err()
        {
            tracing::debug!("devices: the authority was given already.");
        }
    }

    // A hot path (every operation here): no span.
    fn shared(&self) -> Option<Arc<Shared>> {
        self.shared.get()?.upgrade()
    }

    /// Reads the ambient realm's register, as it is now.
    // A hot path (every sign-in and token request): no span.
    pub fn read<T>(&self, f: impl FnOnce(&Reader<'_>) -> T) -> T {
        let one = realm::current();
        let tree = Live {
            live: &self.live,
            index: &self.index,
            realm: &one.id,
            base: self.registry.base_dn_of(&one),
        };
        f(&Reader {
            tree: &tree,
            find: &self.found.of(&one.id),
        })
    }

    /// Asks something of the register in a realm, by its id.
    // A hot path (every issuance): no span.
    pub fn in_realm<T>(&self, id: &str, f: impl FnOnce(&Register) -> T) -> T {
        let one = self.registry.get(id).unwrap_or_else(realm::current);
        realm::run_sync(one, || f(self))
    }

    // One act over a copy, whose steps are the caller's to take once it is
    // written.
    fn over<T>(
        &self,
        world: &dyn reg::World,
        tree: &mut Directory,
        realm_id: &str,
        f: impl FnOnce(&mut Acting<'_>) -> T,
    ) -> Option<T> {
        let place = LiveDir::realm_index(tree, realm_id)?;
        Some(f(&mut Acting {
            world,
            tree: InTree {
                directory: tree,
                realm: place,
            },
            find: &self.found.of(realm_id),
        }))
    }

    /// One act of the ambient realm, written. `f` may run again, so it does
    /// nothing but act on the register. `in_turn` is an operation of
    /// `/admin-api`, which has the registers' turn already.
    ///
    /// Not on a crypto or a request thread, as `Door::act`.
    #[tracing::instrument(level = "debug", skip(self, f))]
    pub fn act<T>(
        &self,
        in_turn: bool,
        mut f: impl FnMut(&mut Acting<'_>) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        let unwritten = || Refused {
            code: codes::STS_DEVICE_0009,
            why: "The directory did not store the change.".into(),
        };
        let Some(shared) = self.shared() else {
            return Err(unwritten());
        };
        let id = realm::current_id();
        let mut keys = Keys::of(&shared);
        loop {
            let world = InAct {
                of: self,
                keys: &keys,
            };
            let once = |dir: &Arc<LiveDir>| {
                self.over(&world, &mut dir.tree(), &id, |register| f(register))
                    .unwrap_or_else(|| Err(unwritten()))
            };
            let done = if in_turn {
                shared.door.act_in_turn(once, unwritten)
            } else {
                shared.door.act(once, unwritten)
            };
            // Once for each key it takes, which are few.
            if !keys.claim()? {
                return done;
            }
        }
    }

    /// Does what follows from an act that is written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn follow(&self, steps: &[Step]) -> Ended {
        follow::take(steps, self)
    }

    /// The devices of people who are gone from a copy, taken out of it in
    /// the act that deleted them (`forgetOwner()`). `gone` are the DNs, by
    /// realm; the steps are for when the act is written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget_owners(
        &self,
        tree: &mut Directory,
        gone: &[(String, String)],
    ) -> Vec<(String, Vec<Step>)> {
        let mut out = Vec::new();
        for (id, dn) in gone {
            let Some(one) = self.registry.get(id) else {
                continue;
            };
            let steps = realm::run_sync(one, || {
                self.over(self, tree, id, |register| {
                    register.forget_owner(dn, "a directory delete").2
                })
            });
            if let Some(steps) = steps.filter(|steps| !steps.is_empty()) {
                out.push((id.clone(), steps));
            }
        }
        out
    }

    /// Takes the steps of [`Register::forget_owners`] once the delete is
    /// kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn follow_kept(self: &Arc<Self>, owed: Vec<(String, Vec<Step>)>) {
        for (id, steps) in owed {
            let (me, one) = (self.clone(), self.registry.get(&id));
            let Some(one) = one else {
                continue;
            };
            unit::after_commit(move || {
                realm::run_sync(one, || {
                    let ended = me.follow(&steps);
                    tracing::info!(
                        "devices: the devices of a deleted person were \
                         removed and {} certificate(s) issued to them \
                         revoked.",
                        ended.certificates
                    );
                });
            });
        }
    }

    /// `recognize(evidence)`, counted, with the use of the device noted
    /// where it is worth a write. The write is made after the answer and
    /// off this thread: a sign-in does not wait for it, and does not fail
    /// with it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn recognise(
        self: &Arc<Self>,
        evidence: &Evidence<'_>,
    ) -> Option<Recognised> {
        let client = evidence.client_id;
        let (found, worth) = self.read(|reader| {
            let now = chrono::Utc::now().timestamp_millis();
            let found = recognition::recognize(reader, evidence, now)?;
            let worth =
                reg::worth_noting(self.as_ref(), reader, &found.device, client);
            Some((found, worth))
        })?;
        self.activity.recognised(&realm::current_id(), found.via);
        if worth {
            self.note_later(found.device.clone(), client.to_string());
        }
        Some(found)
    }

    fn note_later(self: &Arc<Self>, device: Device, client: String) {
        let me = self.clone();
        unit::after_commit(move || {
            let Some(shared) = me.shared() else {
                return;
            };
            // Without a runtime there is nobody to write it for.
            if tokio::runtime::Handle::try_current().is_err() {
                return;
            }
            let one = realm::current();
            let blocking = shared.deps.threads.blocking.clone();
            // Nothing waits for it, and a stop may leave it undone: it is
            // when the device was last used, to the resolution the realm
            // set.
            let task = async move {
                let done = blocking.run(move || {
                    realm::run_sync(one, || {
                        me.act(false, |register| {
                            Ok(register.note_recognized(&device, &client))
                        })
                    })
                });
                match done.await {
                    Ok(Ok(noted)) => {
                        tracing::debug!("devices: a use was noted: {noted}");
                    }
                    Ok(Err(no)) => {
                        tracing::debug!("devices: a use: {}", no.why);
                    }
                    Err(e) => tracing::debug!("devices: a use: {e}"),
                }
            };
            drop(unit::background(LAST_USE, task));
        });
    }

    /// `current(fact)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn current(&self, fact: &Json) -> Option<Json> {
        self.read(|reader| recognition::current(reader, fact))
    }

    /// Whether a sign-on session is that person's and lasts.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn is_live(&self, session: &str, owner: &str) -> bool {
        self.shared().is_some_and(|shared| {
            shared.deps.sessions.session_is_live(session, Some(owner))
        })
    }

    /// `events()`: the realm's, oldest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn events(&self) -> Vec<Json> {
        let mut out: Vec<Json> = self
            .events
            .entries()
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        out.sort_by(|a, b| {
            let at = |row: &Json| row["at"].as_f64().unwrap_or(0.0);
            at(a).total_cmp(&at(b))
        });
        out
    }

    // `cacheRegistry.makeRoom()`: the oldest go until no more than the most
    // are left. Once the unit is kept: events that come together would each
    // let go of the same oldest rows, and all but one would be refused.
    fn make_room(&self) {
        let most = self.settings.value_of("devices.eventsKept").as_int();
        let most = usize::try_from(most).unwrap_or(1).max(1);
        let events = self.events.clone();
        let counters = self.counters.get().cloned();
        unit::after_commit(move || {
            let events = events.in_realm(&realm::current_id());
            if events.len() <= most {
                return;
            }
            let mut all = events.entries();
            all.sort_by(|(_, a), (_, b)| {
                let at = |row: &Json| row["at"].as_f64().unwrap_or(0.0);
                at(a).total_cmp(&at(b))
            });
            let over = all.len() - most;
            for (key, _) in all.iter().take(over) {
                events.delete(key);
            }
            if let Some(counters) = counters {
                counters.events.evicted(over);
            }
        });
    }

    fn certificate_revoked(
        &self,
        authority: &Authority,
        device: &str,
        key: &Json,
        reason: &str,
        actor: &str,
    ) -> bool {
        let family = string_or(key.get("proof"), "");
        let Some((_, label)) =
            ENROLLED_OVER.iter().find(|(id, _)| *id == family)
        else {
            return false;
        };
        let serial = string_or(key["material"].get("serial"), "");
        if serial.is_empty() || key["kind"] != "x509" {
            return false;
        }
        let serial = sts_pki::authority::merge::normal_serial(&serial);
        let by = if actor.is_empty() {
            String::new()
        } else {
            format!("; revoked by {actor}")
        };
        let done = authority.revoke(
            &realm::current_id(),
            &family,
            &serial,
            Some(reason),
            &string_or(key["material"].get("subject"), ""),
            &format!("issued over {label} to urn:sts:device:{device}{by}"),
        );
        let ok = done.is_ok();
        let already = done.as_ref().is_ok_and(|done| done.already);
        if let Err(no) = &done {
            tracing::error!(
                "{}devices: a certificate of device {device} was not \
                 revoked ({reason}): {}",
                tag(codes::STS_DEVICE_0032),
                no.errors.join(" ")
            );
        }
        let mut row = json!({
            "category": "protocol", "action": "enrollment.revoke",
            "protocol": label,
            "outcome": if ok { "success" } else { "failure" },
            "actor": actor, "target": format!("urn:sts:device:{device}"),
            "summary": format!(
                "{} device certificate {}({reason})",
                if ok { "a" } else { "could not revoke a" },
                if ok { "was revoked " } else { "" }),
            "detail": {
                "serialHex": serial, "family": family, "already": already,
            },
        });
        if !ok {
            row["errorCode"] = json!(codes::STS_DEVICE_0032.to_string());
        }
        self.audited(&row);
        ok
    }

    fn audited(&self, row: &Json) {
        if self.audit.audit(row).is_none() {
            tracing::debug!("devices: an audit row was not kept.");
        }
    }
}

impl reg::World for Register {
    fn setting(&self, key: &str) -> Json {
        setting_json(self.settings.value_of(key))
    }
    fn now_ms(&self) -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
    fn security_keys(&self, username: &str) -> Vec<Json> {
        self.shared()
            .map(|shared| shared.deps.credentials.keys_of(username))
            .unwrap_or_default()
    }
}

impl Latch for Register {
    fn row(&self, key: &str) -> Option<Json> {
        self.requirement.get(key)
    }
    fn set_row(&self, key: &str, row: Json) {
        self.requirement.set(key, row);
    }
    fn mode_requires(&self) -> bool {
        self.mode.requires_compliant_device_for_admin()
    }
    fn is_administrator(&self, username: &str) -> bool {
        use sts_registers::port::RosterRoles as _;
        let Some(shared) = self.shared() else {
            return false;
        };
        let roster = &shared.registers.roster;
        let held = roster.roles_of(username, &realm::current_id());
        held["groups"].as_array().is_some_and(|groups| {
            groups
                .iter()
                .any(|g| g["role"] == "read" || g["role"] == "write")
        })
    }
    fn audit(&self, row: &Json) {
        self.audited(row);
    }
}

/// The standing requirement as the issuance gate asks it.
impl Register {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn admin_in_force(&self) -> bool {
        requirement::in_force(self)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn admin_enforced(&self) -> bool {
        requirement::enforced(self)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_admin_allowed(&self, asked: &Json, device: Option<&Json>) {
        requirement::note_allowed(self, asked, device);
    }
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn requirement_view(&self) -> Json {
        requirement::view(self)
    }
}

impl Follower for Register {
    fn event(&self, row: &Json) {
        let key = random::or_stop(random::random_uuid());
        self.events.set(&key, row.clone());
        self.make_room();
    }

    fn audit(&self, row: &Json) {
        self.audited(row);
    }

    fn signal(&self, signal: Signal, notice: &Object) {
        let notice = Json::Object(notice.clone());
        self.signals.say(match signal {
            Signal::Device => Change::Device(notice),
            Signal::CredentialCompromised => Change::Compromised(notice),
            Signal::SessionsRevoked => Change::SessionsRevoked(notice),
        });
    }

    fn end_sessions(&self, device: &str, via: &str, entity: &str) -> usize {
        let Some(shared) = self.shared() else {
            return 0;
        };
        let sessions = &shared.deps.sessions;
        let of_the_device = |session: &Json| {
            session["events"].as_array().is_some_and(|events| {
                events
                    .iter()
                    .any(|one| one["registeredDevice"]["id"] == device)
            })
        };
        let ended = sessions
            .store()
            .entries()
            .into_iter()
            .filter(|(_, session)| of_the_device(session))
            .filter(|(id, _)| {
                sessions.end_session_by_id(id, via, entity).is_some()
            })
            .count();
        tracing::info!(
            "devices: {ended} sign-on session(s) device {device} \
             authenticated were ended ({via})."
        );
        ended
    }

    fn revoke_certificates(
        &self,
        device: &str,
        keys: &[Json],
        reason: &str,
        actor: &str,
    ) -> usize {
        let Some(authority) = self.authority.get() else {
            return 0;
        };
        keys.iter()
            .filter(|key| {
                self.certificate_revoked(authority, device, key, reason, actor)
            })
            .count()
    }

    fn end_grants(
        &self,
        device: &str,
        bound: &Bound,
        entity: &str,
        actor: &str,
        why: &str,
    ) -> (usize, usize) {
        let Some(shared) = self.shared() else {
            return (0, 0);
        };
        let deps = &shared.deps;
        let named: Vec<String> = bound
            .keys
            .iter()
            .chain(&bound.x5t)
            .chain(&bound.spki)
            .cloned()
            .collect();
        let grants = deps.oauth.gnap.end_for_device(
            &named,
            &json!({
                "why": format!("its client key belongs to device {device}, \
                                marked compromised"),
                "actor": actor, "via": "the device register",
                "initiatingEntity": entity,
            }),
        );
        let holds = |held: &[String], row: &Json, name: &str| {
            let one = string_or(row.get(name), "");
            !one.is_empty() && held.contains(&one)
        };
        let tokens = deps.oauth.tokens.register.revoke_where(
            &realm::current_id(),
            &|row| {
                holds(&bound.jkt, row, "jkt")
                    || holds(&bound.x5t, row, "x5t")
                    || holds(&bound.spki, row, "x5tSpki")
            },
            why,
            sts_oauth::grant_signals::Act::by(entity),
            chrono::Utc::now().timestamp_millis(),
        );
        (grants, tokens)
    }

    // The status list of Android attestations is not in this runtime yet,
    // so there is no download to ask for.
    fn android_registered(&self, what: &str) {
        tracing::debug!("devices: an Android chain was registered: {what}");
    }
}

/// The sign-in service's port.
impl sts_authn::ports::Devices for Recogniser {
    fn recognize(
        &self,
        ask: &Json,
        request: &sts_authn::ports::Request,
    ) -> Result<Json, String> {
        let text = |name: &str| string_or(ask.get(name), "");
        let certificate = request.certificate.as_ref().map(|one| Certificate {
            der: one.der.to_vec(),
            verified: one.verified,
        });
        let (credential, client) =
            (text("webauthnCredentialId"), text("clientId"));
        let found = self.0.recognise(&Evidence {
            certificate: certificate.as_ref(),
            credential_id: &credential,
            subject: ask.get("subject").and_then(Json::as_str),
            client_id: &client,
            ..Evidence::default()
        });
        Ok(found.map_or(Json::Null, |found| found.fact))
    }

    // The hello of a connection is the risk engine's evidence, which is not
    // in this runtime.
    fn client_hello(&self, _: &sts_authn::ports::Request) -> Option<Json> {
        None
    }
}

/// The register, as the sign-in service holds it.
pub(crate) struct Recogniser(pub Arc<Register>);

/// Leaves the client certificate of the connection on a request of the
/// sign-in service, which may know the device by it. One that is refused on
/// revocation proves nothing, and is left off.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn certificate_of(
    axum::extract::State(trust): axum::extract::State<Arc<crate::trust::Trust>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let connection: Option<sts_tls::ConnectionFacts> =
        request.extensions().get().cloned();
    let presented = connection
        .as_ref()
        .and_then(|one| one.tls.as_ref())
        .is_some_and(|tls| !tls.peer_chain.is_empty());
    if presented {
        let peer = trust.client_of(connection).await;
        let peer = peer.filter(|one| one.revocation_refused.is_none());
        if let Some(one) = peer {
            let certificate = sts_authn::ports::PresentedCertificate {
                der: Arc::new(one.der),
                verified: one.verified,
            };
            request.extensions_mut().insert(certificate);
        }
    }
    next.run(request).await
}

/// The people among the entries an act took away: those gone from the copy,
/// and not there under another name.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn people_gone(
    taken: &[sts_store::live_directory::WriteOver],
    base: &str,
) -> Vec<String> {
    let users = format!(",ou=users,{}", base.to_lowercase());
    let id = |entry: &sts_directory::Entry| entry.entry_uuid();
    taken
        .iter()
        .filter(|one| one.mine.is_none() && one.key.ends_with(&users))
        .filter_map(|one| one.was.as_ref())
        .filter(|was| {
            !taken
                .iter()
                .filter_map(|other| other.mine.as_ref())
                .any(|entry| !id(was).is_empty() && id(entry) == id(was))
        })
        .map(|was| was.dn.clone())
        .collect()
}

/// The lifecycle of no realm but the default one, for a test's store.
#[cfg(test)]
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn tests_lifecycle() -> Arc<sts_core::realm_lifecycle::RealmLifecycle>
{
    let settings =
        Arc::new(Settings::new(serde_json::json!({}), Default::default()));
    let mode = Mode::shared(settings.clone());
    sts_core::realm_lifecycle::RealmLifecycle::new(
        Arc::new(RealmRegistry::new(Arc::new(
            sts_core::realm::SettingsEnvironment::new(
                settings.clone(),
                Vec::new(),
            ),
        ))),
        settings,
        mode,
    )
}
