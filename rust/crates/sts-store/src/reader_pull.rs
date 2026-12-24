// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The change-log pull a request's read barrier waits for
//! (`sts_cluster::coordination::ReadBarrier`).
//!
//! **ONE QUESTION FOR AS LONG AS A REQUEST MAY WAIT.** What proves a reader is
//! any pull that began after it. Asked again every few seconds, the question
//! would begin anew each time, and with it which pull will do: while a pull
//! takes longer than one asking, none ever would, and a reader would be
//! refused although one begun after it had long ended. So this waits for
//! `workers.readBarrierTimeoutMs` in one piece, and says every few seconds
//! how far the pull is ([`crate::replication::Replication::caught_up`]).

use std::sync::Weak;

use sts_cluster::coordination::ChangePull;
use sts_cluster::schedule::BoxFuture;
use sts_core::unit::Time;

use crate::persistence::Persistence;

/// The pull of one process's store.
pub struct ReaderPull(pub Weak<Persistence>);

impl ChangePull for ReaderPull {
    fn pull(&self) -> BoxFuture<'_, Result<bool, String>> {
        let p = self.0.upgrade();
        Box::pin(async move {
            let Some(p) = p else {
                return Ok(true);
            };
            let pulled = p.caught_up(Time::default()).await;
            pulled.map(|()| true).map_err(|behind| behind.to_string())
        })
    }

    fn coordinates(&self) -> bool {
        self.0.upgrade().is_some_and(|p| p.coordinates())
    }
}
