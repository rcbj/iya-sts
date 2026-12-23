// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERIODIC WORK, as the scheduler's jobs: the dead-letter sweep and
//! its probes, the maintenance of streams, RISC's opt-outs, this service's
//! own collectors, and the partners' poll.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Kind, Schedule, Scope, Unit};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_ssf::ports::Clock as _;
use sts_ssf::streams::{self, StreamStore as _};
use sts_ssf::transmit::{self, Event, NewStatus, Upkeep};
use sts_ssf::{events, owner, queue};
use tokio::runtime::Handle;

use super::here::Here;
use super::own::Totals;
use super::partner::Polled;
use super::stores::Object;
use super::Ssf;

const SSF: &str = "ssf/ssf.ts";

/// Who said last why its poll failed, by realm and surface
/// (`STS-SSF-0144`): said once, and again when it changes.
pub(super) type LastWhy = Mutex<HashMap<String, String>>;

type Work = fn(&Ssf, &Handle) -> Result<Json, String>;

// A job's body, on the blocking pool in the run's realm.
fn body(ssf: &Arc<Ssf>, work: Work) -> sts_cluster::schedule::JobRun {
    let ssf = Arc::downgrade(ssf);
    Arc::new(move |_| {
        let ssf = ssf.clone();
        Box::pin(async move { run(&ssf, work).await })
    })
}

async fn run(ssf: &Weak<Ssf>, work: Work) -> Result<Json, String> {
    let ssf = ssf.upgrade().ok_or("the service is stopping")?;
    let (one, runtime) = (realm::current(), Handle::current());
    let deps = &ssf.shared.deps;
    deps.oauth.reload_directory();
    let me = ssf.clone();
    let done = deps.threads.blocking.run(move || {
        realm::run_sync(one, || {
            me.shared.door.refresh();
            work(&me, &runtime)
        })
    });
    done.await.map_err(|e| e.to_string())?
}

fn off(
    ssf: &Arc<Ssf>,
    why: impl Fn(&Here) -> String + Send + Sync + 'static,
) -> sts_cluster::schedule::OffCheck {
    let ssf = Arc::downgrade(ssf);
    Arc::new(move |id: &str| {
        let Some(ssf) = ssf.upgrade() else {
            return Ok("the service is stopping".to_string());
        };
        let registry = &ssf.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(realm::current);
        Ok(realm::run_sync(one, || why(&ssf.here("internal"))))
    })
}

fn every(key: &str, unit: Unit) -> Schedule {
    Schedule::EverySetting {
        key: key.to_string(),
        unit,
    }
}

/// Every job of the family.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn all(ssf: &Arc<Ssf>) -> Vec<JobSpec> {
    let mut sweep = JobSpec::new(
        "ssf.dead-letter-sweep",
        "Shared Signals dead-letter sweep",
        "Deletes this process's expired dead letters, probes dead streams \
         that are due (one node only) and logs the summary of what was \
         dead-lettered since the last sweep.",
        SSF,
        every("ssf.deadLetterSweepS", Unit::S),
    );
    sweep.kind = Kind::PerProcess;
    sweep.run = Some(body(ssf, |ssf, rt| Ok(ssf.sweep(rt))));

    let mut upkeep = JobSpec::new(
        "ssf.stream-maintenance",
        "Shared Signals stream maintenance",
        "Pauses, disables or deletes a stream whose receiver has been \
         inactive for ssf.inactivityTimeoutS (SSF 1.0 section 8.1.1), \
         announcing a pause or disable with a stream-updated event first, \
         and sends a verification event to every enabled stream that has had \
         none from this transmitter for ssf.verificationEveryS (section \
         8.1.4).",
        SSF,
        every("ssf.streamMaintenanceSweepS", Unit::S),
    );
    upkeep.scope = Scope::Realm;
    upkeep.off = Some(off(ssf, Here::nothing_to_maintain));
    upkeep.run = Some(body(ssf, |ssf, rt| ssf.here("internal").maintain(rt)));

    let mut opt_outs = JobSpec::new(
        "risc.opt-out-effective",
        "RISC opt-outs becoming effective",
        "Sends RISC opt-out-effective for every account whose holder opted \
         out on /portal/signals at least risc.optOutDelayHours ago and did \
         not cancel (RISC 1.0 section 2.8), which moves the account to the \
         opt-out state. It first deletes the register's day-old markers.",
        SSF,
        Schedule::Every(Arc::new(|| 5.0 * 60.0 * 1000.0)),
    );
    opt_outs.scope = Scope::Realm;
    opt_outs.off = Some(off(ssf, |here| {
        let on = here.on("risc.enabled");
        if on { "" } else { "risc.enabled is off" }.to_string()
    }));
    opt_outs.run = Some(body(ssf, |ssf, rt| {
        ssf.here("http").opt_outs(rt).map_err(|e| e.to_string())
    }));

    let mut own = JobSpec::new(
        "ssf.internal-poll",
        "Console and portal Shared Signals poll",
        "This service's own admin console and user portal collect the \
         Security Event Tokens waiting on their streams, in every realm, \
         over RFC 8936 poll from /ssf/poll \u{2014} verified, recorded, \
         acted on and acknowledged (#771).",
        SSF,
        every("ssf.internalPollMs", Unit::Ms),
    );
    own.nice = Some(0.0);
    own.off = Some(off(ssf, |here| {
        let why = if !here.on("ssf.enabled") {
            "ssf.enabled is off"
        } else if !here.on("ssf.internalReceivers") {
            "ssf.internalReceivers is off"
        } else {
            ""
        };
        why.to_string()
    }));
    own.run = Some(body(ssf, |ssf, rt| Ok(ssf.poll_own(rt))));

    let mut partners = JobSpec::new(
        "ssf.foreign-poll",
        "Federation partners' Shared Signals poll",
        "Polls every federation relationship whose partner's Shared Signals \
         stream is a poll stream (RFC 8936): the Security Event Tokens it \
         holds are verified, acted on and acknowledged. It first deletes the \
         stream markers of relationships forgotten a day ago.",
        "ssf/ssf_transmitters.ts",
        every("ssf.foreignPollS", Unit::S),
    );
    partners.run = Some(body(ssf, |ssf, rt| Ok(ssf.poll_partners(rt))));
    vec![sweep, upkeep, opt_outs, own, partners]
}

impl Ssf {
    // Every realm, one after another.
    fn in_each(&self, channel: &'static str, mut work: impl FnMut(&Here)) {
        let here = self.here(channel);
        for one in self.shared.deps.registry.list() {
            realm::run_sync(one, || work(&here));
        }
    }

    // `sweepSignals()`.
    fn sweep(&self, rt: &Handle) -> Json {
        self.in_each("http", |here| {
            if let Err(e) = here.sweep(rt) {
                tracing::error!(
                    "{}ssf: the dead-letter sweep failed in the \"{}\" \
                     realm: {e}",
                    tag(codes::STS_SSF_0097),
                    realm::current_id()
                );
            }
        });
        json!({ "swept": true })
    }

    // `receivers.pollAll()`.
    fn poll_own(&self, rt: &Handle) -> Json {
        let mut all = Totals::default();
        self.in_each("internal", |here| {
            self.seed_once(here);
            for (surface, done) in here.poll_own(rt) {
                let why = match done {
                    Ok(done) => {
                        all.add(&done);
                        String::new()
                    }
                    Err(why) => {
                        all.streams += 1;
                        all.failed += 1;
                        why
                    }
                };
                self.say_once(surface.id, surface.label, why);
            }
        });
        all.to_json()
    }

    fn say_once(&self, id: &str, label: &str, why: String) {
        let here = realm::current_id();
        let key = format!("{here}|{id}");
        let mut last =
            self.last_why.lock().unwrap_or_else(PoisonError::into_inner);
        if last.get(&key).map_or("", String::as_str) == why {
            return;
        }
        if why.is_empty() {
            last.remove(&key);
            tracing::info!(
                "ssf: the {label} in the \"{here}\" realm collects its \
                 events again."
            );
            return;
        }
        tracing::error!(
            "{}ssf: the {label} could not collect its events in the \
             \"{here}\" realm: {why}. They stay queued and the next run tries \
             again; this is logged again only when the outcome changes.",
            tag(codes::STS_SSF_0144)
        );
        last.insert(key, why);
    }

    // `ssf_transmitters.pollAll()`: one after another, and one that fails is
    // said and passed over.
    fn poll_partners(&self, rt: &Handle) -> Json {
        let (mut polled, mut received, mut refused) = (0, 0, 0);
        let mut purged = 0;
        self.in_each("internal", |here| {
            purged += here.purge_forgotten();
            for id in here.partner_polls() {
                let done = match here.poll_partner(rt, &id, Duration::ZERO) {
                    Ok(None) => continue,
                    Ok(Some(done)) => done,
                    Err(why) => Polled {
                        why,
                        ..Polled::default()
                    },
                };
                polled += 1;
                received += done.received;
                refused += done.refused;
                if !done.why.is_empty() {
                    tracing::error!(
                        "{}ssf: polling the federation partner {id} in the \
                         \"{}\" realm failed: {}. The next run tries again.",
                        tag(codes::STS_SSF_0116),
                        realm::current_id(),
                        done.why
                    );
                }
            }
        });
        json!({ "relationships": polled, "received": received,
                "refused": refused, "markersPurged": purged })
    }
}

impl Here {
    // `sweepSignalsRealm()`.
    fn sweep(&self, rt: &Handle) -> Result<(), String> {
        let new = self.stores.take_new_letters();
        let world = self.world();
        let mut all = queue::Swept::default();
        for id in self.stores.streams_with_letters() {
            let owner = match self.stream(&id) {
                Some(record) => self.owner_of(&record)?,
                None => owner::receiver(self, "").map_err(|e| e.to_string())?,
            };
            let one = streams::change(self.stores.as_ref(), &id, |unit| {
                queue::sweep_letters(world, &owner, unit)
            })
            .map_err(|e| e.to_string())?;
            all.expired += one.expired;
            all.orphaned += one.orphaned;
            all.trimmed += one.trimmed;
            all.held += one.held;
        }
        let dead: Vec<Object> = self
            .records()?
            .into_iter()
            .filter(|record| {
                record["delivery"]["method"] == json!(streams::DELIVERY_PUSH)
                    && queue::is_dead(record)
            })
            .collect();
        let here = realm::current_id();
        let letters: usize = new.by_stream.values().sum();
        let now = self.now_ms() as f64;
        let due = dead.iter().filter(|record| {
            record.get("nextProbeAtMs").and_then(Json::as_f64) <= Some(now)
        });
        let did = [
            ("held", all.held),
            ("letters", letters),
            ("expired", all.expired),
            ("orphaned", all.orphaned),
            ("trimmed", all.trimmed),
            ("deadStreams", dead.len()),
            ("probes", due.count()),
        ];
        self.stores.with_sweeps(|kept| kept.note(world, &did));
        if letters > 0 || all.trimmed > 0 {
            let mut most: Vec<_> = new.by_stream.iter().collect();
            most.sort_by(|a, b| b.1.cmp(a.1));
            let listed = |rows: Vec<(&String, &usize)>| {
                rows.iter()
                    .map(|(name, n)| format!("{name} {n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let top = listed(most.into_iter().take(5).collect());
            tracing::warn!(
                "{}ssf: {letters} Security Event Token(s) could not be \
                 delivered in the \"{here}\" realm since the last sweep and \
                 are on dead-letter queues ({} stream(s){}; by code: {}). {} \
                 dead letter(s) held, {} expired and deleted, {} deleted \
                 over ssf.deadLetterMaxPerStream; {} dead stream(s). Inspect \
                 them on /admin/ssf.",
                tag(codes::STS_SSF_0094),
                new.by_stream.len(),
                if top.is_empty() {
                    String::new()
                } else {
                    format!("; most: {top}")
                },
                listed(new.by_code.iter().collect()),
                all.held,
                all.expired,
                all.trimmed,
                dead.len()
            );
        } else if all.expired > 0 || all.orphaned > 0 {
            tracing::debug!(
                "ssf: {} dead letter(s) older than ssf.deadLetterRetentionS \
                 and {} of deleted streams were removed in the \"{here}\" \
                 realm; {} held.",
                all.expired,
                all.orphaned,
                all.held
            );
        }
        for record in dead {
            self.probe_once(rt, &record);
        }
        Ok(())
    }

    // Node lets one node of the cluster probe. Here each process sweeps and
    // a claim on the stream's probe lets one of them make it.
    fn probe_once(&self, rt: &Handle, record: &Object) {
        let id = record["stream_id"].as_str().unwrap_or("");
        let due = record.get("nextProbeAtMs").and_then(Json::as_f64);
        let due = due.unwrap_or(0.0);
        if due > chrono::Utc::now().timestamp_millis() as f64 {
            return;
        }
        let value = format!("{id} {due}");
        let claims = &self.shared.deps.claims;
        let asked = claims.claim(
            "ssf.stream-probe",
            &value,
            &realm::current_id(),
            300_000.0,
        );
        match rt.block_on(asked) {
            Ok(_) => self.probe(rt, record),
            Err(ClaimRefused::Held) => {}
            Err(ClaimRefused::Store(e)) => tracing::warn!(
                "{}ssf: the probe of {id} could not be claimed: {e}",
                tag(codes::STS_SSF_0097)
            ),
        }
    }

    fn records(&self) -> Result<Vec<Object>, String> {
        self.stores.records().map_err(|e| e.to_string())
    }

    fn nothing_to_maintain(&self) -> String {
        let realm_wide = self.number("ssf.inactivityTimeoutS") != 0
            || self.number("ssf.verificationEveryS") != 0;
        let one_does = || {
            let world = self.world();
            // One that cannot be read is a reason to run, which says why.
            self.records().map_or(true, |all| {
                all.iter().filter(|r| !owner::is_internal(r)).any(|record| {
                    self.owner_of(record).map_or(true, |by| {
                        let every = by
                            .setting(world, "ssf.verificationEveryS")
                            .value
                            .as_f64()
                            .unwrap_or(0.0);
                        streams::inactivity_timeout(world, &by, record) > 0
                            || every > 0.0
                    })
                })
            })
        };
        if realm_wide || one_does() {
            return String::new();
        }
        "ssf.inactivityTimeoutS and ssf.verificationEveryS are both 0, no \
         application sets either for its streams, and no person holds a poll \
         stream"
            .to_string()
    }

    // `maintainStreams()`.
    fn maintain(&self, rt: &Handle) -> Result<Json, String> {
        let (mut inactive, mut verified, mut seen) = (0, 0, 0);
        for record in self.records()? {
            if owner::is_internal(&record) {
                continue;
            }
            seen += 1;
            let (idle, told) = self.item(
                rt,
                "ssf.stream-maintenance",
                Result::is_ok,
                move |here, rt| here.maintain_one(rt, &record),
            )??;
            inactive += usize::from(idle);
            verified += usize::from(told);
        }
        Ok(json!({ "inactive": inactive, "verified": verified,
                   "streams": seen }))
    }

    // One stream: whether it was idle, and whether it was sent a
    // verification.
    fn maintain_one(
        &self,
        rt: &Handle,
        record: &Object,
    ) -> Result<(bool, bool), String> {
        let id = record["stream_id"].as_str().unwrap_or("").to_string();
        let by = self.owner_of(record)?;
        let due = streams::change(self.stores.as_ref(), &id, |unit| {
            unit.record.as_mut().map(|record| {
                let due = transmit::upkeep(self.world(), &by, record);
                (due, record.clone())
            })
        })
        .map_err(|e| e.to_string())?;
        let Some((due, record)) = due else {
            return Ok((false, false));
        };
        match due {
            Upkeep::Nothing => Ok((false, false)),
            Upkeep::Verify => {
                let event = Event {
                    uri: format!("{}verification", events::SSF_PREFIX),
                    ..Event::default()
                };
                if let Err(no) = self.transmit(rt, &record, &event) {
                    tracing::debug!("ssf: {id}: {}", no.why);
                }
                Ok((false, true))
            }
            Upkeep::Stop {
                status,
                reason,
                idle_s,
            } => {
                let done = self.stop(rt, &record, status, &reason);
                self.audit(json!({
                    "action": "ssf.stream.status", "target": id,
                    "summary": format!(
                        "The stream is now {status}: inactive for {idle_s}s \
                         (ssf.inactivityTimeoutS)"),
                    "detail": { "ok": done },
                }));
                Ok((true, false))
            }
            Upkeep::Delete { reason, idle_s } => {
                self.retire(rt, &record, &reason)?;
                self.audit(json!({
                    "action": "ssf.stream.delete", "target": id,
                    "summary": format!(
                        "A Shared Signals stream was deleted after {idle_s}s \
                         with no activity from its receiver \
                         (ssf.inactivityTimeoutS)"),
                }));
                Ok((true, false))
            }
        }
    }

    /// A status this transmitter chose; whether it took.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stop(
        &self,
        rt: &Handle,
        record: &Object,
        status: &str,
        reason: &str,
    ) -> bool {
        let to = NewStatus {
            status,
            reason,
            for_health: false,
        };
        self.change_status(rt, record, to)
            .inspect_err(|no| {
                tracing::debug!("ssf: not {status}: {}", no.errors.join(" "));
            })
            .is_ok()
    }

    /// `retireStream()`: its receiver is told it is disabled, and it goes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retire(
        &self,
        rt: &Handle,
        record: &Object,
        reason: &str,
    ) -> Result<(), String> {
        let told = record["status"] == json!("disabled")
            || owner::is_internal(record)
            || self.stop(rt, record, "disabled", reason);
        tracing::debug!(told, "ssf: a stream retired");
        self.remove_stream(record["stream_id"].as_str().unwrap_or(""))
    }

    // `purgeMarkers()`: a forgotten relationship's marker, a day old.
    fn purge_forgotten(&self) -> usize {
        const KEEP_MS: f64 = 24.0 * 3600.0 * 1000.0;
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let view = self.stores.partner_streams.in_realm(&realm::current_id());
        let old = view.pick(|_, row| {
            row["deleted"] == json!(true)
                && row["deletedAt"].as_f64().unwrap_or(0.0) + KEEP_MS < now
        });
        old.iter().filter(|(id, _)| view.delete(id)).count()
    }

    // The relationships whose partner is polled.
    fn partner_polls(&self) -> Vec<String> {
        let view = self.stores.partner_streams.in_realm(&realm::current_id());
        view.pick(|id, row| {
            row["delivery"] == json!("poll")
                && row["state"] == json!("streaming")
                && row["pollEndpoint"].as_str().is_some_and(|s| !s.is_empty())
                && self.receives_from(id)
        })
        .into_iter()
        .map(|(id, _)| id)
        .collect()
    }
}
