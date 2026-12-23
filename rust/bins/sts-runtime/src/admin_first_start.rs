// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A START FINDS MISSING (#444): `server.js`'s bootstrap step and
//! `common/credentials.ts`'s `bootstrapOnce()` and `bootstrap()`.
//!
//! A realm the store holds no entry of is built, as one that is created is
//! ([`RealmBuilder`]): its containers, this service's own applications and
//! the native roles, and the demonstration people where the mode seeds
//! them. A realm the store does hold is left as it was stored: an entry
//! somebody deleted does not come back. Then every realm's bootstrap
//! administrator, and in product mode, where nobody in the realm holds a
//! password, the one that opens it.
//!
//! **ONE NODE DOES IT.** Every seeded client has random values of its own
//! and every generated password is one, so nodes that start together on an
//! empty store must not each make them: a realm's step runs under one claim
//! (`ops.bootstrap`), after this node has read what others stored, and as
//! one unit of work. A node that finds the claim held seeds nothing and
//! goes on, as in Node, and every request reads the directory anew, so the
//! winner's entries are served as they arrive. Where the winner dies first,
//! the next start of any node does the step.
//!
//! A store that cannot say who holds the claim runs nothing
//! (`STS-AUTHN-0185`): a password another node may be replacing is not
//! printed.
//!
//! NOT PORTED: a realm homed in another cell (`bootstrapHomedElsewhere()`),
//! the remote PEPs made service accounts, the database login's own rotation
//! (`common/database_login.ts`), and what later releases add to
//! applications a store already holds (`fillApiPermissions()` and the
//! others beside it).

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, Realm};
use sts_core::unit::{Ended, Units};
use sts_directory::EntryExt;
use sts_pdp::store::PolicyStore;
use sts_store::persistence::Persistence;

use super::bootstrap::{bootstrap_name, Seeder};
use super::realm_seed::RealmBuilder;
use super::LiveDir;

/// `BOOTSTRAP_CLAIM_TTL_MS`.
const CLAIM_TTL_MS: f64 = 300_000.0;

/// How often a step the store would not take is tried.
const ATTEMPTS: usize = 3;

/// What a start finds missing, made.
pub struct FirstStart {
    pub builder: Arc<RealmBuilder>,
    pub seeder: Arc<Seeder>,
    pub claims: Arc<dyn Claims>,
    pub persistence: Arc<Persistence>,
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

    /// This node's directory with what the others stored.
    async fn catch_up(&self) {
        // Nothing to do where this process does not coordinate.
        self.persistence.sync_now().await;
        self.builder.dir.reload();
    }

    async fn in_realm(
        &self,
        one: &Arc<Realm>,
        units: &Arc<Units>,
    ) -> Result<(), String> {
        let mut failed = 0;
        loop {
            let claimed = self
                .claims
                .claim("ops.bootstrap", "administrator", &one.id, CLAIM_TTL_MS)
                .await;
            let claim = match claimed {
                Ok(claim) => claim,
                Err(ClaimRefused::Held) => {
                    tracing::info!(
                        "credentials: another node holds the bootstrap for \
                         the \"{}\" realm. This node seeds nothing and \
                         generates no password; if one is generated it is \
                         in THAT node's log. What that node stores is \
                         served here as it arrives.",
                        one.id
                    );
                    self.catch_up().await;
                    return Ok(());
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
            self.catch_up().await;
            let ended = units
                .run("the bootstrap", async { self.step(one) }, |_| true)
                .await;
            let stored = match ended {
                Ended::Committed(done) | Ended::RolledBack(done) => {
                    // What is nobody's unit is stored before the next node
                    // may ask.
                    let flushed = self.persistence.flush().await;
                    flushed.map(|_| ()).map_err(|e| (e, done))
                }
                Ended::Refused(done, why) => Err((why.to_string(), done)),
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

    /// The step itself, in the realm.
    fn step(&self, one: &Realm) -> Done {
        if !self.is_built(&one.id) {
            self.builder.build(&one.id);
            if one.id == realm::DEFAULT_ID {
                self.first_policy(&one.id);
            }
            self.builder.dir.write_back();
        }
        self.seeder.seed_account(&one.id);
        let done = self.password(&one.id);
        self.seeder.report_closed_console(&one.id);
        done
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
    fn password(&self, id: &str) -> Done {
        let seeder = &self.seeder;
        if seeder.mode.current() != "product" {
            return None;
        }
        self.builder.dir.reload();
        let anybody = self.builder.dir.with(|t| {
            LiveDir::realm_index(t, id).is_some_and(|r| {
                t.realms()[r].entries.values().any(|e| {
                    e.values("userpassword").iter().any(|v| !v.is_empty())
                })
            })
        });
        if anybody {
            self.remove_leftover_file(id);
            return None;
        }
        let name =
            bootstrap_name(&seeder.settings, &seeder.mode, &seeder.secrets);
        if name.is_empty() {
            return None;
        }
        let supplied = seeder
            .settings
            .value_of("admin.bootstrapPassword")
            .as_str()
            .to_string();
        let given = !supplied.is_empty();
        let made = if given {
            Ok(supplied)
        } else {
            seeder.credentials.generate_password(&name)
        };
        let set = made.and_then(|password| {
            seeder.give_password(id, &name, &password, given)?;
            Ok(password)
        });
        let password = match set {
            Ok(password) => password,
            Err(why) => {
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
                return None;
            }
        };
        if given {
            tracing::warn!(
                "PRODUCT MODE BOOTSTRAP: \"{name}\" in the \"{id}\" realm \
                 was given the password in admin.bootstrapPassword, which \
                 is not printed. Nobody in this realm held one. CHANGE IT: \
                 sign in at /admin."
            );
            return None;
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
        file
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
    /// or generated. Whether it must be changed is as it was.
    #[tracing::instrument(level = "debug", skip(self, password))]
    pub(super) fn give_password(
        &self,
        id: &str,
        name: &str,
        password: &str,
        given: bool,
    ) -> Result<(), String> {
        if given && sts_crypto::secrets::is_hashed_secret(password) {
            let wrote = self
                .credentials
                .directory()
                .map(|d| d.write_password(name, password, Some(&[])));
            return match wrote {
                Some(Ok(true)) => Ok(()),
                Some(Err(e)) => Err(e.to_string()),
                _ => Err(format!("The hash was not stored for {name}.")),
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
            return Err(set.value["errors"].to_string());
        }
        if reset {
            self.write_flag(id, name, "pwdReset", "TRUE");
        }
        Ok(())
    }

    /// `reportClosedConsole()`: a console nobody can enter, said once at the
    /// start rather than found by being refused (#103).
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn report_closed_console(&self, id: &str) {
        if self.mode.predicate("opensConsoleToAnyone").unwrap_or(false) {
            return;
        }
        let name = bootstrap_name(&self.settings, &self.mode, &self.secrets);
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
