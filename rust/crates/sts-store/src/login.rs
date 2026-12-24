// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a database's connections are made with, which changes while the
//! service runs: a password rotated in its secret store (#2220) and a
//! client certificate renewed on disk (#2254).
//!
//! * **New credentials are a pool of their own.** Whoever holds a connection
//!   keeps it, since a session outlives a change of its role's password; it
//!   is not used again once it is given back.
//! * **A refused login is not the end** (#2412): a rotation stores the new
//!   password before it changes the role, so a process that has not read it
//!   yet is refused first. It is read again, and where it has changed the
//!   connection is made once more.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::tls_client::TlsClientPair;

use crate::driver::{StoreFuture, StoreResult};

/// What a connection is made with. Not to be printed.
#[derive(Clone, Default, PartialEq)]
pub struct Credentials {
    /// The connection string, its password in it.
    pub url: String,
    pub client: Option<TlsClientPair>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials")
    }
}

/// How many connections a process keeps, and what it waits for
/// (`persistence.poolSize`, `poolWaitMs`, `connectTimeoutMs`,
/// `idleTimeoutMs`; #2220).
#[derive(Clone, Copy, Debug)]
pub struct Pooling {
    pub connections: usize,
    /// For one that is free.
    pub wait: Duration,
    /// For a new one to be made.
    pub connect: Duration,
    /// How long one is kept that nobody uses.
    pub idle: Duration,
}

impl Pooling {
    /// At most so many, and Node's defaults for the rest.
    // Hot path (once a store): no span.
    pub fn of(connections: usize) -> Pooling {
        Pooling {
            connections,
            wait: Duration::from_secs(5),
            connect: Duration::from_secs(5),
            idle: Duration::from_secs(30),
        }
    }

    /// Every connection of the pool was in use for the whole of the wait.
    // Hot path (a refusal is built, not entered): no span.
    pub(crate) fn none_free(&self) -> String {
        format!(
            "no connection of the pool was free within {:?} \
             (persistence.poolWaitMs); all {} are in use \
             (persistence.poolSize)",
            self.wait,
            self.connections.max(2)
        )
    }

    /// There was room for one, and the server did not answer in time.
    // Hot path (a refusal is built, not entered): no span.
    pub(crate) fn not_made(&self) -> String {
        format!(
            "no connection to the database was made within {:?} \
             (persistence.connectTimeoutMs)",
            self.connect
        )
    }
}

/// Reads the credentials again after a login was refused, and hands the
/// store what it found.
pub type ReadAgain =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// A database's login ([`crate::Driver::login`]).
pub trait Login: Send + Sync {
    /// What new connections are made with now.
    fn credentials(&self) -> Credentials;
    /// Makes every connection from now on with these. One that would not be
    /// dialled (`STS-STORE-0078`) changes nothing.
    fn dial_with(&self, next: Credentials) -> StoreResult<()>;
    /// What the server ends a statement after, on every connection from now
    /// on; `0` for nothing. Set once the store is open and read back: the
    /// schema's migrations and the restore take as long as they take.
    fn bound_statements(&self, ms: u64) -> StoreResult<()>;
    /// Whether the database takes these: one login, on a connection of its
    /// own that is not kept.
    fn try_login<'a>(&'a self, with: &'a Credentials) -> StoreFuture<'a, ()>;
    /// Whom a refused login is told to, once.
    fn read_again_with(&self, read: ReadAgain);
}

/// A statement the server ended at its limit (`noteCancelled()`).
// Hot path (a failed statement): no span.
pub(crate) fn cancelled(e: &dyn std::fmt::Display) {
    tracing::warn!(
        "{}persistence: a statement was cancelled at its statement timeout \
         (persistence.statementTimeoutMs, unless it set its own): {e}",
        tag(codes::STS_STORE_0178)
    );
}

/// A pool and what its connections are made with.
pub(crate) struct Held<P> {
    pub with: Credentials,
    pub pool: P,
}

struct Current<P> {
    held: Arc<Held<P>>,
    /// The store is closed: a pool that takes this one's place gives no
    /// connection out either.
    closed: bool,
}

/// The pool new connections come from.
pub(crate) struct Dialled<P> {
    now: RwLock<Current<P>>,
    read: OnceLock<ReadAgain>,
}

impl<P> Dialled<P> {
    // Hot path (once a store): no span.
    pub(crate) fn new(with: Credentials, pool: P) -> Dialled<P> {
        Dialled {
            now: RwLock::new(Current {
                held: Arc::new(Held { with, pool }),
                closed: false,
            }),
            read: OnceLock::new(),
        }
    }

    // Hot path (every statement): no span.
    pub(crate) fn now(&self) -> Arc<Held<P>> {
        self.now
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .held
            .clone()
    }

    /// The one before, to be let go of. After the close the next one is
    /// `shut` before anybody sees it: it is there for its credentials.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn replace(
        &self,
        with: Credentials,
        pool: P,
        shut: impl FnOnce(&P),
    ) -> Arc<Held<P>> {
        let next = Arc::new(Held { with, pool });
        let mut now = self.now.write().unwrap_or_else(PoisonError::into_inner);
        if now.closed {
            shut(&next.pool);
        }
        std::mem::replace(&mut now.held, next)
    }

    /// No pool gives a connection out from here on; the one that is current,
    /// for the caller to close.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn close(&self) -> Arc<Held<P>> {
        let mut now = self.now.write().unwrap_or_else(PoisonError::into_inner);
        now.closed = true;
        now.held.clone()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn read_again_with(&self, read: ReadAgain) {
        if self.read.set(read).is_err() {
            tracing::debug!("a refused login is told to somebody already");
        }
    }

    /// The pool to ask in place of one whose login was refused, or that was
    /// replaced while it was asked; `None` where there is no other.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn instead_of(
        &self,
        was: &Arc<Held<P>>,
        refused: bool,
    ) -> Option<Arc<Held<P>>> {
        let mut now = self.now();
        if refused && Arc::ptr_eq(&now, was) {
            if let Some(read) = self.read.get() {
                read().await;
                now = self.now();
            }
        }
        (!Arc::ptr_eq(&now, was)).then_some(now)
    }
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
