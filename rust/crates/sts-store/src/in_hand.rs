// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NOTHING IS STORED AFTER A CLOSE. A closed pool gives no connection out,
//! and one that is out already goes on: whoever holds it could store a row
//! after the stop has returned, over what the next process has stored by
//! then. So both database drivers know the connections that are out, and a
//! close that they outlast ends them.
//!
//! It is the server that ends them, by their numbers. Letting go of them here
//! is not enough: a statement that waits for a lock does not notice that its
//! client has gone, and stores its row once it has the lock.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use deadpool_postgres::{ConfigConnectImpl, Connect};
use postgres_openssl::MakeTlsConnector;
use tokio::task::{AbortHandle, JoinHandle};

/// How long a close waits for a connection to be given back. Less than the
/// store's stop waits for the close.
pub(crate) const PATIENCE: Duration = Duration::from_secs(2);

fn locked<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// This process's PostgreSQL connections: the server's number for each, and
/// the task that drives it.
#[derive(Clone, Default)]
pub(crate) struct Driven(Arc<Mutex<Driving>>);

#[derive(Default)]
struct Driving {
    is_ended: bool,
    all: Vec<(i32, AbortHandle)>,
}

impl Driven {
    /// Waits for [`PATIENCE`] until every one has been given back and is
    /// done, then stops the others here. Answers the server's numbers of
    /// those, which it still has to end: a statement it has begun goes on
    /// without its client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn end(&self) -> Vec<i32> {
        let done = async {
            while !locked(&self.0).all.iter().all(|(_, one)| one.is_finished())
            {
                tokio::task::yield_now().await;
            }
        };
        let all_done = tokio::time::timeout(PATIENCE, done).await.is_ok();
        let mut all = {
            let mut driving = locked(&self.0);
            driving.is_ended = true;
            std::mem::take(&mut driving.all)
        };
        if all_done {
            return Vec::new();
        }
        all.retain(|(_, one)| !one.is_finished());
        all.iter().for_each(|(_, one)| one.abort());
        all.into_iter().map(|(number, _)| number).collect()
    }

    // One that was being made as the pool closed is ended as it is made:
    // nothing was sent over it.
    fn note(&self, number: i32, task: &JoinHandle<()>) {
        let mut driving = locked(&self.0);
        if driving.is_ended {
            task.abort();
        }
        driving.all.retain(|(_, one)| !one.is_finished());
        driving.all.push((number, task.abort_handle()));
    }
}

/// Dials as the pool's own connector does, and notes the connection.
#[derive(Clone)]
pub(crate) struct Dialer {
    pub(crate) dials: Arc<ConfigConnectImpl<MakeTlsConnector>>,
    pub(crate) driven: Driven,
}

impl Dialer {
    /// Has the server end these, and waits until it has undone what they had
    /// open.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn end_on_the_server(
        &self,
        config: &tokio_postgres::Config,
        numbers: &[i32],
    ) -> Result<(), tokio_postgres::Error> {
        let (client, task) = self.dials.connect(config).await?;
        client
            .execute(
                "SELECT pg_terminate_backend(n) FROM unnest($1::int[]) n",
                &[&numbers],
            )
            .await?;
        while client
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE pid = ANY($1)",
                &[&numbers],
            )
            .await?
            .get::<_, i64>(0)
            > 0
        {
            tokio::task::yield_now().await;
        }
        drop(client);
        task.await.unwrap_or_else(|e| {
            tracing::debug!("postgres: the last connection: {e}");
        });
        Ok(())
    }
}

type Dialled =
    Result<(tokio_postgres::Client, JoinHandle<()>), tokio_postgres::Error>;

impl Connect for Dialer {
    // A hot path (every connection): no span.
    fn connect(
        &self,
        config: &tokio_postgres::Config,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Dialled> + Send + '_>>
    {
        let made = self.dials.connect(config);
        Box::pin(async move {
            let (client, task) = made.await?;
            let row = client.query_one("SELECT pg_backend_pid()", &[]);
            self.driven.note(row.await?.get(0), &task);
            Ok((client, task))
        })
    }
}

/// The MariaDB connections that are out, by the server's numbers. Counted,
/// since one given back may be out again before its last holder is done.
#[derive(Clone, Default)]
pub(crate) struct InHand(Arc<Mutex<HashMap<u32, usize>>>);

impl InHand {
    // A hot path (every statement): no span.
    pub(crate) fn hold<T>(&self, of: T, id: u32) -> Held<T> {
        *locked(&self.0).entry(id).or_default() += 1;
        Held {
            of,
            ticket: Ticket(self.clone(), id),
        }
    }

    // A hot path, a question: no span.
    pub(crate) fn numbers(&self) -> Vec<u32> {
        locked(&self.0).keys().copied().collect()
    }
}

struct Ticket(InHand, u32);

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut all = locked(&self.0 .0);
        let left = all.get(&self.1).map_or(0, |held| held - 1);
        if left == 0 {
            all.remove(&self.1);
        } else {
            all.insert(self.1, left);
        }
    }
}

/// A connection, or a transaction with its own, while somebody has it.
pub(crate) struct Held<T> {
    of: T,
    ticket: Ticket,
}

impl<T> Deref for Held<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.of
    }
}

impl<T> DerefMut for Held<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.of
    }
}

impl Held<mysql_async::Transaction<'static>> {
    // A hot path (every write): no span.
    pub(crate) async fn commit(self) -> mysql_async::Result<()> {
        let Held { of, ticket } = self;
        let done = of.commit().await;
        drop(ticket);
        done
    }

    // As above: no span, a hot path.
    pub(crate) async fn rollback(self) -> mysql_async::Result<()> {
        let Held { of, ticket } = self;
        let done = of.rollback().await;
        drop(ticket);
        done
    }
}
