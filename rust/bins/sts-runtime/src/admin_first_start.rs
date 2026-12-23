// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A START FINDS MISSING (#444): `server.js`'s bootstrap step and
//! `common/credentials.ts`'s `bootstrapOnce()` and `bootstrap()`.
//!
//! A realm the store holds no entry of is built, as one that is created is
//! ([`RealmBuilder`]): its containers, this service's own applications and
//! the native roles, and the demonstration people where the mode seeds
//! them. A realm the store does hold keeps what it was stored with: a person
//! somebody deleted does not come back, and an application somebody edited
//! stays as edited. What Node puts back at every start is put back
//! (`service_state.ts`'s `reseedAfterRestore()`): this service's own
//! applications and the native roles where they are missing, and what this
//! release added to them. Then every realm's bootstrap administrator, and
//! in product mode, where nobody in the realm holds a password, the one that
//! opens it.
//!
//! **ONE NODE DOES IT.** Every seeded client has random values of its own
//! and every generated password is one, so nodes that start together on an
//! empty store must not each make them: a realm's step runs under one claim
//! (`ops.bootstrap`), after this node has read what others stored, and as
//! one unit of work.
//!
//! **A NODE THAT FINDS THE CLAIM HELD** seeds nothing. Where the store gave
//! it the realm it goes on, as in Node, and every request reads the directory
//! anew, so what the winner puts back is served as it arrives. Where it was
//! given NO realm, or a part of one, it waits for the claim: a Node process
//! has seeded a directory of its own by then and serves that, and this one
//! would serve a realm with no console and nobody in it. A winner that dies
//! gives the claim up when it expires, and a waiting node does the step.
//!
//! A store that cannot say who holds the claim runs nothing
//! (`STS-AUTHN-0185`): a password another node may be replacing is not
//! printed.
//!
//! **NO RANDOM VALUE, NO START.** An application's secret, the
//! administrator's name and its password are never made of nothing.
//!
//! The step seals and hashes, so it runs on a crypto thread.
//!
//! NOT PORTED: a realm homed in another cell (`bootstrapHomedElsewhere()`),
//! the remote PEPs made service accounts, and the database login's own
//! rotation (`common/database_login.ts`).

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, Realm};
use sts_core::unit::{Ended, Units};
use sts_directory::EntryExt;
use sts_pdp::store::PolicyStore;
use sts_store::persistence::Persistence;
use sts_threads::crypto::CryptoPool;

use super::bootstrap::{bootstrap_name, known_name, Seeder};
use super::realm_seed::RealmBuilder;
use super::LiveDir;

/// `BOOTSTRAP_CLAIM_TTL_MS`.
const CLAIM_TTL_MS: f64 = 300_000.0;

/// How often a node with nothing of the realm asks for the claim again.
const ASK_AGAIN: Duration = Duration::from_millis(250);

/// How often a step the store would not take is tried.
const ATTEMPTS: usize = 3;

/// What a start finds missing, made.
#[derive(Clone)]
pub struct FirstStart {
    pub builder: Arc<RealmBuilder>,
    pub seeder: Arc<Seeder>,
    pub claims: Arc<dyn Claims>,
    pub persistence: Arc<Persistence>,
    pub crypto: Arc<CryptoPool>,
    /// The console's policies, whose first one is seeded here.
    pub policies: Arc<PolicyStore>,
}

/// What a realm's step answered: the password file it wrote, taken away
/// again where the step is not stored.
type Done = Option<PathBuf>;

impl FirstStart {
    /// Every realm's step, one realm after another. After the store is open
    /// and before anything is served.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn run(&self, units: &Arc<Units>) -> Result<(), String> {
        for one in self.builder.registry.list() {
            let step = self.in_realm(&one, units);
            realm::run(one.clone(), step).await?;
        }
        Ok(())
    }

    fn is_built(&self, id: &str) -> bool {
        self.builder.dir.with(|t| {
            LiveDir::realm_index(t, id)
                .is_some_and(|r| !t.realms()[r].entries.is_empty())
        })
    }

    /// Whether the store gave this node a realm somebody can run: the last
    /// things a step writes are there, and not only its first. They may be
    /// stored one after another.
    fn is_whole(&self, id: &str) -> bool {
        let seeder = &self.seeder;
        self.is_built(id)
            && !seeder.administered_by(id, "").is_empty()
            && (seeder.mode.current() != "product" || self.is_entered(id))
    }

    /// Whether anybody in the realm holds a password.
    fn is_entered(&self, id: &str) -> bool {
        self.builder.dir.with(|t| {
            LiveDir::realm_index(t, id).is_some_and(|r| {
                t.realms()[r].entries.values().any(|e| {
                    e.values("userpassword").iter().any(|v| !v.is_empty())
                })
            })
        })
    }

    /// This node's directory with what the others stored; false where not
    /// all of it could be had.
    async fn catch_up(&self) -> bool {
        // None where this process does not coordinate: it has everything.
        let synced = self.persistence.sync_now().await;
        self.builder.dir.reload();
        synced.is_none_or(|s| s.caught_up)
    }

    async fn in_realm(
        &self,
        one: &Arc<Realm>,
        units: &Arc<Units>,
    ) -> Result<(), String> {
        let mut failed = 0;
        let mut waiting = false;
        // Asked of what this start restored, and not again: the realm
        // arriving piece by piece is not one this node has.
        self.builder.dir.reload();
        let whole = self.is_whole(&one.id);
        loop {
            let claimed = self
                .claims
                .claim("ops.bootstrap", "administrator", &one.id, CLAIM_TTL_MS)
                .await;
            let claim = match claimed {
                Ok(claim) => claim,
                Err(ClaimRefused::Held) => {
                    if whole {
                        tracing::info!(
                            "credentials: another node holds the bootstrap \
                             for the \"{}\" realm. This node seeds nothing \
                             and generates no password; if one is generated \
                             it is in THAT node's log.",
                            one.id
                        );
                        self.catch_up().await;
                        return Ok(());
                    }
                    if !waiting {
                        waiting = true;
                        tracing::info!(
                            "credentials: another node holds the bootstrap \
                             for the \"{}\" realm, and this node does not \
                             have that realm yet. It serves nothing until that \
                             node has finished.",
                            one.id
                        );
                    }
                    tokio::time::sleep(ASK_AGAIN).await;
                    continue;
                }
                Err(ClaimRefused::Store(why)) => {
                    tracing::error!(
                        "{}credentials: the bootstrap for the \"{}\" realm \
                         was NOT attempted: this node could not ask the \
                         store whether another node is running it ({why}). \
                         Restart once the store answers.",
                        tag(codes::STS_AUTHN_0185),
                        one.id
                    );
                    return Ok(());
                }
            };
            if !self.catch_up().await {
                tracing::warn!(
                    "credentials: catching up before the bootstrap of the \
                     \"{}\" realm did not finish.",
                    one.id
                );
                if !whole {
                    // Another node may have built it.
                    self.claims.release(&claim.handle).await;
                    failed += 1;
                    if failed == ATTEMPTS {
                        return Err(format!(
                            "{}the \"{}\" realm's bootstrap: what other \
                             nodes stored could not be read.",
                            tag(codes::STS_AUTHN_0064),
                            one.id
                        ));
                    }
                    continue;
                }
            }
            let (this, realm_of) = (self.clone(), one.clone());
            let step = self.crypto.run(move || this.step(&realm_of));
            let ended = units
                .run("the bootstrap", step, |out| matches!(out, Ok(Ok(_))))
                .await;
            let stored = match ended {
                Ended::Committed(Ok(Ok(done))) => {
                    // What is nobody's unit is stored before the next node
                    // may ask.
                    let flushed = self.persistence.flush().await;
                    flushed.map(|_| ()).map_err(|e| (e, done))
                }
                Ended::Refused(Ok(Ok(done)), why) => {
                    Err((why.to_string(), done))
                }
                // It could not be worked out, and would not be a second
                // time.
                Ended::Committed(Ok(Err(why)))
                | Ended::RolledBack(Ok(Err(why)))
                | Ended::Refused(Ok(Err(why)), _) => {
                    self.claims.release(&claim.handle).await;
                    return Err(format!(
                        "{}the \"{}\" realm's bootstrap: {why}",
                        tag(codes::STS_AUTHN_0064),
                        one.id
                    ));
                }
                Ended::Committed(Err(e))
                | Ended::RolledBack(Err(e))
                | Ended::Refused(Err(e), _) => Err((e.to_string(), None)),
                Ended::RolledBack(Ok(Ok(done))) => {
                    Err(("it was put back".to_string(), done))
                }
            };
            if let Err((_, Some(file))) = &stored {
                // Its password opens nothing.
                if let Err(e) = std::fs::remove_file(file) {
                    tracing::debug!("credentials: {}: {e}", file.display());
                }
            }
            self.claims.release(&claim.handle).await;
            let Err((why, _)) = stored else {
                return Ok(());
            };
            failed += 1;
            if failed == ATTEMPTS {
                return Err(format!(
                    "{}the \"{}\" realm's bootstrap could not be stored: \
                     {why}",
                    tag(codes::STS_AUTHN_0064),
                    one.id
                ));
            }
        }
    }

    /// The step itself, in the realm. `Err` where no random value could be
    /// made, before anything that needed one is written.
    fn step(&self, one: &Realm) -> Result<Done, String> {
        let seeder = &self.seeder;
        self.builder.dir.reload();
        bootstrap_name(&seeder.settings, &seeder.mode, &seeder.secrets)?;
        if self.is_built(&one.id) {
            self.builder.reseed(&one.id)?;
        } else {
            self.builder.build(&one.id)?;
            if one.id == realm::DEFAULT_ID {
                self.first_policy(&one.id);
            }
        }
        self.builder.dir.write_back();
        seeder.seed_account(&one.id);
        seeder.remote_peps.everybody(&one.id, "startup");
        let done = self.password(&one.id)?;
        seeder.report_closed_console(&one.id);
        Ok(done)
    }

    /// The root policy a new service starts with, in the default realm alone
    /// and only where there is no policy at all.
    fn first_policy(&self, id: &str) {
        let seeded = self.policies.snapshot(id).and_then(|held| {
            if held.rows.is_empty() {
                self.policies.seed(id)
            } else {
                Ok(false)
            }
        });
        if let Err(fault) = seeded {
            tracing::warn!(
                "{}xacml: the first policy was not written: {fault}",
                tag(codes::STS_XACML_0059)
            );
        }
    }

    /// `bootstrap()`: the password a product realm is entered with, where
    /// nobody in it holds one. A person holding one means the service is
    /// reachable, whatever the administrator there is called.
    fn password(&self, id: &str) -> Result<Done, String> {
        let seeder = &self.seeder;
        if seeder.mode.current() != "product" {
            return Ok(None);
        }
        self.builder.dir.reload();
        if self.is_entered(id) {
            self.remove_leftover_file(id);
            return Ok(None);
        }
        let name =
            bootstrap_name(&seeder.settings, &seeder.mode, &seeder.secrets)?;
        if name.is_empty() {
            return Ok(None);
        }
        let supplied = seeder
            .settings
            .value_of("admin.bootstrapPassword")
            .as_str()
            .to_string();
        let given = !supplied.is_empty();
        let password = if given {
            supplied
        } else {
            seeder.credentials.generate_password(&name)?
        };
        if password.is_empty() {
            return Err("the generated password was empty".to_string());
        }
        let set = seeder.give_password(id, &name, &password, given)?;
        if let Err(why) = set {
            tracing::error!(
                "{}credentials: PRODUCT MODE AND NOBODY CAN SIGN IN to the \
                 \"{id}\" realm. {} {why}",
                tag(if given {
                    codes::STS_AUTHN_0205
                } else {
                    codes::STS_AUTHN_0064
                }),
                if given {
                    "The password given in admin.bootstrapPassword was \
                     refused, and was NOT replaced with a generated one:"
                } else {
                    "The bootstrap account could not be given a password:"
                }
            );
            return Ok(None);
        }
        if given {
            tracing::warn!(
                "PRODUCT MODE BOOTSTRAP: \"{name}\" in the \"{id}\" realm \
                 was given the password in admin.bootstrapPassword, which \
                 is not printed. Nobody in this realm held one. CHANGE IT: \
                 sign in at /admin."
            );
            return Ok(None);
        }
        let file = self.write_file(id, &name, &password);
        match &file {
            Some(file) => tracing::warn!(
                "PRODUCT MODE BOOTSTRAP: \"{name}\" in the \"{id}\" realm \
                 was given a generated password, which is in the file {}. \
                 Nobody in this realm held one. CHANGE IT: sign in at \
                 /admin. A start after it is changed removes the file.",
                file.display()
            ),
            // `admin.logBootstrapPassword`, or a file that could not be
            // written: a service nobody can enter is worse than this line.
            None => tracing::warn!(
                "PRODUCT MODE BOOTSTRAP, SHOWN ONCE: \"{name}\" in the \
                 \"{id}\" realm was given the generated password {password} \
                 Nobody in this realm held one. CHANGE IT: sign in at /admin."
            ),
        }
        Ok(file)
    }

    /// `bootstrapPasswordFile()`: one a realm (#1969), whose id cannot
    /// leave the directory.
    fn file(&self, id: &str) -> PathBuf {
        let dir = self.seeder.settings.value_of("persistence.dataDir");
        PathBuf::from(dir.as_str()).join(if id == realm::DEFAULT_ID {
            "bootstrap-admin-password".to_string()
        } else {
            format!("bootstrap-admin-password-{id}")
        })
    }

    /// `writeBootstrapPassword()`: only this service's user can read it.
    fn write_file(&self, id: &str, name: &str, password: &str) -> Done {
        let logs = self
            .seeder
            .settings
            .value_of("admin.logBootstrapPassword")
            .as_bool();
        if logs {
            return None;
        }
        let file = self.file(id);
        let write = || {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&file)?;
            // One that was there keeps the mode it had.
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            writeln!(out, "{name}:{password}")?;
            out.sync_all()
        };
        match write() {
            Ok(()) => Some(file),
            Err(e) => {
                tracing::debug!("credentials: {}: {e}", file.display());
                None
            }
        }
    }

    /// `removeLeftoverBootstrapPassword()`: the file of an earlier start,
    /// once the password in it no longer opens its account. Nodes may share
    /// the data directory, so one that still does may be a password nobody
    /// has read yet (#1969).
    fn remove_leftover_file(&self, id: &str) {
        let file = self.file(id);
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::debug!("credentials: {}: {e}", file.display());
                String::new()
            }
        };
        let opens =
            text.trim_end().split_once(':').is_some_and(|(who, word)| {
                self.builder.dir.with(|t| {
                    LiveDir::realm_index(t, id)
                        .and_then(|r| t.locate(r, who))
                        .and_then(|e| e.first("userpassword"))
                        .is_some_and(|held| {
                            sts_crypto::secrets::verify_secret(word, held)
                        })
                })
            });
        if opens {
            tracing::info!(
                "credentials: kept the bootstrap password file {} because \
                 the password in it still opens its account; a start after \
                 that password is changed removes it.",
                file.display()
            );
            return;
        }
        match std::fs::remove_file(&file) {
            Ok(()) => tracing::info!(
                "credentials: removed the bootstrap password file {} because \
                 the password in it no longer opens its account.",
                file.display()
            ),
            Err(e) => tracing::error!(
                "{}credentials: the bootstrap password file {} could not be \
                 removed: {e}",
                tag(codes::STS_AUTHN_0567),
                file.display()
            ),
        }
    }
}

impl Seeder {
    /// A password for the bootstrap administrator: `given` by the operator
    /// (as itself, held to the policy, or as a hash, stored as it stands)
    /// or generated. Whether it must be changed is as it was. The inner
    /// answer is a password that was refused; the outer `Err` is one that
    /// could not be worked on at all, where Node's throws.
    #[tracing::instrument(level = "debug", skip(self, password))]
    pub(super) fn give_password(
        &self,
        id: &str,
        name: &str,
        password: &str,
        given: bool,
    ) -> Result<Result<(), String>, String> {
        if given && sts_crypto::secrets::is_hashed_secret(password) {
            let wrote = self
                .credentials
                .directory()
                .map(|d| d.write_password(name, password, Some(&[])));
            return match wrote {
                Some(Ok(true)) => Ok(Ok(())),
                Some(Err(e)) => Err(e.to_string()),
                _ => Ok(Err(format!("The hash was not stored for {name}."))),
            };
        }
        let reset = self.dir.with(|t| {
            LiveDir::realm_index(t, id)
                .and_then(|r| t.locate(r, name))
                .and_then(|e| e.first("pwdreset"))
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        });
        let set = self.credentials.set_password(
            name,
            password,
            &json!({ "generated": !given }),
        )?;
        if set.value["ok"] != Json::Bool(true) {
            return Ok(Err(set.value["errors"].to_string()));
        }
        if reset {
            self.write_flag(id, name, "pwdReset", "TRUE");
        }
        Ok(Ok(()))
    }

    /// `reportClosedConsole()`: a console nobody can enter, said once at the
    /// start rather than found by being refused (#103).
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn report_closed_console(&self, id: &str) {
        if self.mode.predicate("opensConsoleToAnyone").unwrap_or(false) {
            return;
        }
        let name = known_name(&self.settings, &self.mode, &self.secrets);
        let seeded = self.flags(id, &name).is_some_and(|f| f.1);
        if seeded || !self.administered_by(id, "").is_empty() {
            return;
        }
        tracing::error!(
            "{}admin_rbac: the console of the \"{id}\" realm is CLOSED TO \
             EVERYBODY. It has no bootstrap administrator (\"{name}\") and \
             nobody holds a console role, and product mode never opens the \
             console to whoever signs in. Grant somebody a role with POST \
             /admin-api/rbac/grant and an access token carrying admin:write.",
            tag(codes::STS_ADMIN_0798)
        );
    }
}

#[cfg(test)]
#[path = "admin_first_start_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "admin_restart_tests.rs"]
mod restart_tests;
#[cfg(test)]
pub(crate) use restart_tests::{Database, Engine};
