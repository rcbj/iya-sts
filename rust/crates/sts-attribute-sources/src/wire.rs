// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The connection a client speaks over, as whoever opened it hands it in.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use sts_core::errors::{codes, ErrorCode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The most a source may say in answer to one lookup, and while a
/// connection to it is made. A row of a person's attributes is a few
/// hundred bytes; what is past this is no such row, and is not read into
/// memory to find that out.
pub const ANSWER_MAX: usize = 1024 * 1024;

/// Why a source could not be asked. `why` holds no password: a client says
/// what the server said, and no server is told one it repeats.
#[derive(Clone, Debug, PartialEq)]
pub struct Unread {
    pub code: ErrorCode,
    pub why: String,
}

impl Unread {
    // Hot path: a constructor.
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Unread {
        Unread {
            code,
            why: why.into(),
        }
    }

    /// The source did not answer, or not as it should: `STS-ATTR-0002`.
    // Hot path: a constructor.
    pub fn failed(why: impl std::fmt::Display) -> Unread {
        Unread::new(codes::STS_ATTR_0002, why.to_string())
    }
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Unread {}

/// A connection that is not TLS yet. Both protocols ask for TLS in their
/// own words first, and neither says anything of value before it.
pub trait Link: AsyncRead + AsyncWrite + Unpin + Send {
    /// Takes the connection to TLS, the server verified as the source says.
    fn secure(self: Box<Self>) -> BoxFuture<'static, Result<Wire, Unread>>;
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A connection whose server was verified.
pub type Wire = Box<dyn Stream>;

/// A connection that reads so many bytes and no more until it is told that
/// a new question is asked.
pub struct Bounded {
    inner: Wire,
    left: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// Gives a [`Bounded`] its allowance anew.
#[derive(Clone)]
pub struct Allowance(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Allowance {
    // Hot path (each lookup).
    pub fn renew(&self) {
        self.0
            .store(ANSWER_MAX, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Default for Allowance {
    fn default() -> Allowance {
        Allowance(std::sync::Arc::new(ANSWER_MAX.into()))
    }
}

impl Bounded {
    // Hot path: a constructor.
    pub fn new(inner: Wire, allowance: &Allowance) -> Bounded {
        Bounded {
            inner,
            left: allowance.0.clone(),
        }
    }
}

impl AsyncRead for Bounded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = into.filled().len();
        let read = Pin::new(&mut self.inner).poll_read(cx, into);
        if let Poll::Ready(Ok(())) = &read {
            let got = into.filled().len() - before;
            let order = std::sync::atomic::Ordering::Relaxed;
            // One connection is read by one task at a time.
            let left = self.left.load(order);
            if got > left {
                return Poll::Ready(Err(io::Error::other(format!(
                    "it answered with more than {ANSWER_MAX} bytes"
                ))));
            }
            self.left.store(left - got, order);
        }
        read
    }
}

impl AsyncWrite for Bounded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
