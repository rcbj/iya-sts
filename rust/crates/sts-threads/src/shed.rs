// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REQUEST THAT WAS REFUSED A CRYPTO THREAD IS ANSWERED 503, WHATEVER ITS
//! HANDLER MADE OF THE REFUSAL.
//!
//! Work goes to the crypto pool from deep inside a handler: a signature is
//! made under four functions whose error is a sentence. Each of them turns
//! an error into its endpoint's own answer, usually a 500, and a client
//! told 500 does not come back in a second. So the pool notes on the
//! REQUEST that it refused, and the layer that opened [`watch`] answers in
//! the handler's place.
//!
//! It replaces only an answer that already failed: a handler that did
//! without the work and succeeded keeps its answer.

use std::cell::Cell;
use std::future::Future;

use crate::crypto::PoolError;

tokio::task_local! {
    static REFUSED: Cell<Option<PoolError>>;
}

/// Runs one request, and says whether the pool refused it work.
// A hot path (every request): no span.
pub async fn watch<F: Future>(request: F) -> (F::Output, Option<PoolError>) {
    REFUSED
        .scope(Cell::new(None), async {
            let out = request.await;
            (out, REFUSED.try_with(Cell::get).unwrap_or(None))
        })
        .await
}

/// Notes a refusal on the request being served, where one is.
#[tracing::instrument(level = "debug")]
pub(crate) fn note(error: PoolError) {
    let noted = REFUSED.try_with(|r| r.set(Some(error)));
    if noted.is_err() {
        // Work asked for outside a request: start-up, a job's body.
        tracing::trace!("threads: no request to note the refusal on.");
    }
}
