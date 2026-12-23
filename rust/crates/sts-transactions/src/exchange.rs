// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT BECAME OF AN OPERATION WHOSE IDENTIFIER WAS REDEEMED
//! (`Transactions.armFinish()`): COMPLETED for an answer of 2xx, FAILED for
//! any other, UNKNOWN when the connection went first.
//!
//! **[`settled`] is the OUTERMOST layer of the service.** What Node hears as
//! the response's `finish` is its final status, after whatever a store that
//! could not commit made of it, and only what is outside every other layer
//! sees that one. It opens the request's exchange, the door notes the
//! redemption it won there, and the answer's body tells when it has been
//! sent.
//!
//! **A door outside it redeems nothing** ([`crate::Transactions::enforce`]
//! refuses): a redemption nobody settles would leave the caller asking for
//! ever what became of it.
//!
//! **Work of the request on another thread takes the exchange with it**
//! ([`carried`]), so that a door which redeems in the middle of an act on the
//! blocking pool is settled as any other.
//!
//! **A request that is dropped** — its client went away, and the server drops
//! what was answering it — settles UNKNOWN: what the operation did, or is
//! still doing on a thread of its own, is not known here. One dropped in the
//! instant between the store's redemption and its note here is left pending,
//! and the retire job makes it UNKNOWN, as it does a process that ended.

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use http_body::{Body as HttpBody, Frame, SizeHint};
use sts_core::errors::ErrorCode;
use sts_core::realm::Realm;

use crate::Transactions;

/// The header that names a redemption to its caller.
pub const REDEMPTION_HEADER: HeaderName =
    HeaderName::from_static("iya-redemption-id");

tokio::task_local! {
    static EXCHANGE: Arc<Exchange>;
}

/// A redemption this request won, and where it was won.
pub(crate) struct Won {
    pub id_hash: String,
    pub redemption_id: String,
    /// The operation's realm, whose audit log the outcome goes to.
    pub realm: Arc<Realm>,
    /// The request's address, for the same row.
    pub address: String,
}

/// Runs work it is handed, once, inside something.
pub type Around = Box<dyn FnOnce(&mut dyn FnMut()) + Send>;

/// How the exchange ended.
pub(crate) enum Ending {
    Answered {
        status: u16,
        code: Option<ErrorCode>,
    },
    Closed,
}

#[derive(Default)]
struct Held {
    won: Option<Won>,
    /// The request was answered or dropped: nobody settles it any more.
    over: bool,
}

#[derive(Default)]
struct Exchange(Mutex<Held>);

impl Exchange {
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends it, with what was redeemed in it.
    fn end(&self) -> Option<Won> {
        let mut held = self.held();
        held.over = true;
        held.won.take()
    }
}

/// Takes this request's exchange to work done for it on a thread of its own,
/// which is run inside what this returns: what is redeemed there is settled
/// with the request's answer. Work still running when the request has gone
/// redeems nothing. `None` outside [`settled`].
// Hot path (every request's work): no span.
pub fn carried() -> Option<Around> {
    let exchange = EXCHANGE.try_with(Arc::clone).ok()?;
    Some(Box::new(move |work| EXCHANGE.sync_scope(exchange, work)))
}

/// Whether this request can note a redemption: it is inside [`settled`], and
/// has noted none, and is still waited for.
// Hot path: no span.
pub(crate) fn is_open() -> bool {
    EXCHANGE
        .try_with(|e| {
            let held = e.held();
            held.won.is_none() && !held.over
        })
        .unwrap_or_default()
}

/// Notes the redemption this request won.
// Hot path: no span.
pub(crate) fn note(won: Won) {
    let noted = EXCHANGE.try_with(|e| e.held().won = Some(won));
    if noted.is_err() {
        // `is_open()` was asked in this same request.
        tracing::debug!("transactions: a redemption outside an exchange.");
    }
}

/// The exchange's own end: a request dropped before it was answered.
struct Open {
    registry: Arc<Transactions>,
    exchange: Arc<Exchange>,
}

impl Drop for Open {
    fn drop(&mut self) {
        let won = self.exchange.end();
        if let Some(won) = won {
            self.registry.settle_later(won, Ending::Closed);
        }
    }
}

/// The layer: the request answered inside an exchange, and the redemption it
/// noted settled when its answer has been sent.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn settled(
    registry: Arc<Transactions>,
    request: Request,
    next: Next,
) -> Response {
    let exchange = Arc::new(Exchange::default());
    let open = Open {
        registry: registry.clone(),
        exchange: exchange.clone(),
    };
    let mut response =
        EXCHANGE.scope(exchange.clone(), next.run(request)).await;
    let won = exchange.end();
    drop(open);
    let Some(won) = won else {
        return response;
    };
    if let Ok(id) = HeaderValue::from_str(&won.redemption_id) {
        response.headers_mut().insert(REDEMPTION_HEADER, id);
    }
    let sending = Sending {
        registry,
        won: Some(won),
        status: response.status().as_u16(),
        code: sts_http::code_of(&response),
    };
    let (parts, inner) = response.into_parts();
    Response::from_parts(parts, Body::new(Answer { inner, sending }))
}

/// A redemption whose answer is on its way.
struct Sending {
    registry: Arc<Transactions>,
    won: Option<Won>,
    status: u16,
    code: Option<ErrorCode>,
}

impl Sending {
    fn end(&mut self, sent: bool) {
        let Some(won) = self.won.take() else {
            return;
        };
        let ending = if sent {
            Ending::Answered {
                status: self.status,
                code: self.code,
            }
        } else {
            Ending::Closed
        };
        self.registry.settle_later(won, ending);
    }
}

/// The answer's body, telling when the last of it was taken to be sent.
struct Answer {
    inner: Body,
    sending: Sending,
}

impl HttpBody for Answer {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => self.sending.end(true),
            Poll::Ready(Some(Err(_))) => self.sending.end(false),
            // A body whose length is known is not polled past its end.
            Poll::Ready(Some(Ok(_))) if self.inner.is_end_stream() => {
                self.sending.end(true)
            }
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        // An empty body is never polled: there was nothing of it to send.
        let sent = self.inner.is_end_stream();
        self.sending.end(sent);
    }
}
