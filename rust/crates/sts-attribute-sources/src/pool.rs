// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONNECTIONS TO EACH SOURCE, AND THE ONE QUESTION
//! (`attribute_source_drivers.ts`).
//!
//! Every source has a pool of its own in this process: at most
//! `attributeSources.poolSize` connections, so a source that does not answer
//! holds up nobody who reads another. A lookup is held to the source's own
//! time from its first step to its last, waiting for a connection, the
//! password's store, the handshake and the answer included. The one who
//! asks drives the connection; a lookup given up takes its connection with
//! it, which is what stops the server too.
//!
//! What a pool is made of is its definition ([`Source::fingerprint`]); a
//! change to any of it is another pool. A failure that is not the query's
//! own time drops it, so that the next lookup reads the password again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sts_core::errors::codes;
use tokio::sync::{OnceCell, Semaphore};

use crate::definition::Source;
use crate::wire::{BoxFuture, Link, Unread};
use crate::{mysql, postgres};

/// How long a connection nobody uses is kept, as Knex's pool keeps one.
const IDLE: Duration = Duration::from_secs(30);
/// What a lookup may take past the source's own time, in which the server
/// says itself that its time ran out.
const GRACE: Duration = Duration::from_millis(250);

/// A row: each column and its values, in the definition's order.
pub type Row = Vec<(String, Vec<String>)>;

/// What a source is asked.
pub struct Question<'a> {
    pub table: &'a str,
    pub key_column: &'a str,
    pub columns: Vec<&'a str>,
    pub key: &'a str,
    pub timeout_ms: u64,
}

/// What it answers.
#[derive(Clone, Debug, PartialEq)]
pub enum Found {
    Nobody,
    Row(Row),
    Several,
}

/// What a source's connections are made with, read once for its pool.
#[derive(Clone, Default)]
pub struct Material {
    pub password: Option<String>,
    /// The PEM text of the source's CA file.
    pub ca_file: String,
}

/// Whoever has the service's outbound door, its secrets and its files.
pub trait Opener: Send + Sync {
    fn material<'a>(
        &'a self,
        realm: &'a str,
        source: &'a Source,
    ) -> BoxFuture<'a, Result<Material, Unread>>;

    /// A connection to the source's host, not TLS yet.
    fn dial<'a>(
        &'a self,
        source: &'a Source,
        material: &'a Material,
    ) -> BoxFuture<'a, Result<Box<dyn Link>, Unread>>;
}

enum Session {
    Postgres(Box<postgres::Session>),
    MySql(Box<mysql::Session>),
}

impl Session {
    async fn ask(&mut self, asked: &Question<'_>) -> Result<Found, Unread> {
        match self {
            Session::Postgres(one) => one.ask(asked).await,
            Session::MySql(one) => one.ask(asked).await,
        }
    }
}

struct Pool {
    made_of: String,
    size: usize,
    places: Semaphore,
    material: OnceCell<Material>,
    idle: Mutex<Vec<(Session, Instant)>>,
}

impl Pool {
    fn idle(&self) -> MutexGuard<'_, Vec<(Session, Instant)>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The connection used last, of those not kept too long.
    fn take(&self) -> Option<Session> {
        let mut idle = self.idle();
        idle.retain(|(_, since)| since.elapsed() < IDLE);
        idle.pop().map(|(session, _)| session)
    }
}

/// The pools of this process, by realm and source.
pub struct Pools {
    opener: Arc<dyn Opener>,
    // realm: its connections are closed with it, and a password read for one
    // of its sources is dropped.
    held: Mutex<HashMap<(String, String), Arc<Pool>>>,
}

impl sts_core::realm_lifecycle::ForgetsRealm for Pools {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.held().retain(|(realm, _), _| realm != id);
    }
}

impl Pools {
    // Hot path: a constructor.
    pub fn new(opener: Arc<dyn Opener>) -> Pools {
        Pools {
            opener,
            held: Mutex::new(HashMap::new()),
        }
    }

    fn held(&self) -> MutexGuard<'_, HashMap<(String, String), Arc<Pool>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pool(&self, realm: &str, source: &Source, size: usize) -> Arc<Pool> {
        let made_of = source.fingerprint(size);
        let key = (realm.to_string(), source.id().to_string());
        let mut held = self.held();
        if let Some(pool) = held.get(&key).filter(|p| p.made_of == made_of) {
            return pool.clone();
        }
        let pool = Arc::new(Pool {
            made_of,
            size,
            places: Semaphore::new(size),
            material: OnceCell::new(),
            idle: Mutex::new(Vec::new()),
        });
        held.insert(key, pool.clone());
        pool
    }

    /// `close()`: drops a source's connections.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn close(&self, realm: &str, id: &str) {
        self.held().remove(&(realm.to_string(), id.to_string()));
    }

    /// Drops one pool, and not another made meanwhile in its place.
    fn drop_pool(&self, realm: &str, id: &str, pool: &Arc<Pool>) {
        let key = (realm.to_string(), id.to_string());
        let mut held = self.held();
        if held.get(&key).is_some_and(|now| Arc::ptr_eq(now, pool)) {
            held.remove(&key);
        }
    }

    /// Closes the connections nobody has used for a while, and forgets a
    /// source nobody reads. For the sweep of the caches.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sweep(&self) {
        self.held().retain(|_, pool| {
            let mut idle = pool.idle();
            idle.retain(|(_, since)| since.elapsed() < IDLE);
            !idle.is_empty() || pool.places.available_permits() < pool.size
        });
    }

    /// `lookup()`: the row a person's key names; `None` for none. More than
    /// one is a refusal, for it names nobody.
    #[tracing::instrument(level = "debug", skip_all, fields(id = source.id()))]
    pub async fn lookup(
        &self,
        realm: &str,
        source: &Source,
        key: &str,
        size: usize,
    ) -> Result<Option<Row>, Unread> {
        let id = source.id();
        let limit = source.timeout_ms();
        let pool = self.pool(realm, source, size);
        let asked = Question {
            table: source.text("table"),
            key_column: source.text("keyColumn"),
            columns: source.columns().map(|(column, _)| column).collect(),
            key,
            timeout_ms: limit,
        };
        let bound = Duration::from_millis(limit) + GRACE;
        let work = self.found(realm, source, &pool, &asked);
        let found = match tokio::time::timeout(bound, work).await {
            Ok(found) => found,
            Err(_) => Err(Unread::new(
                codes::STS_ATTR_0003,
                format!(
                    "attribute source {id} did not answer within {limit} ms."
                ),
            )),
        };
        match found {
            Ok(Found::Nobody) => Ok(None),
            Ok(Found::Row(row)) => Ok(Some(row)),
            Ok(Found::Several) => Err(Unread::new(
                codes::STS_ATTR_0004,
                format!(
                    "attribute source {id} has more than one row whose {} is \
                     the person's key; it names nobody.",
                    source.text("keyColumn")
                ),
            )),
            Err(e) => {
                if e.code != codes::STS_ATTR_0003 {
                    self.drop_pool(realm, id, &pool);
                }
                Err(e)
            }
        }
    }

    async fn found(
        &self,
        realm: &str,
        source: &Source,
        pool: &Arc<Pool>,
        asked: &Question<'_>,
    ) -> Result<Found, Unread> {
        let said = |e: Unread| Unread {
            why: format!(
                "attribute source {} could not be read: {}",
                source.id(),
                e.why
            ),
            ..e
        };
        let _place = pool.places.acquire().await.map_err(Unread::failed)?;
        // A connection that was kept may have been closed by the server
        // meanwhile, which only asking shows. The question changes nothing,
        // so it is asked again, over one that is new.
        if let Some(mut kept) = pool.take() {
            match kept.ask(asked).await {
                Ok(found) => {
                    pool.idle().push((kept, Instant::now()));
                    return Ok(found);
                }
                Err(e) if e.code == codes::STS_ATTR_0003 => {
                    return Err(said(e))
                }
                Err(e) => {
                    tracing::debug!("a kept connection: {}", e.why);
                    pool.idle().clear();
                }
            }
        }
        let material = pool
            .material
            .get_or_try_init(|| self.opener.material(realm, source))
            .await?;
        let link = self.opener.dial(source, material).await?;
        let (database, user) = (source.text("database"), source.text("user"));
        let password = material.password.as_deref();
        let mut session = match source.text("dialect") {
            "postgres" => {
                postgres::Session::open(link, database, user, password)
                    .await
                    .map(|one| Session::Postgres(Box::new(one)))
            }
            "mysql" => mysql::Session::open(link, database, user, password)
                .await
                .map(|one| Session::MySql(Box::new(one))),
            other => Err(Unread::new(
                codes::STS_ATTR_0005,
                format!("\"{other}\" is not a dialect this service reads"),
            )),
        }
        .map_err(said)?;
        let found = session.ask(asked).await.map_err(said)?;
        pool.idle().push((session, Instant::now()));
        Ok(found)
    }
}
