// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! How many threads of each kind, from the settings and the container.

use sts_core::settings::{keys, Settings};

use crate::container::Container;

/// The sizes a process starts with. All four need a restart to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSizes {
    pub request: usize,
    pub crypto: usize,
    pub blocking: usize,
    pub crypto_queue: usize,
}

impl ThreadSizes {
    /// `threads.*`, with 0 for the request and crypto threads meaning one
    /// per CPU of the container.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_settings(
        settings: &Settings,
        container: &Container,
    ) -> ThreadSizes {
        let read = |key| {
            usize::try_from(settings.process_value(key).as_int()).unwrap_or(0)
        };
        let per_cpu = |key| match read(key) {
            0 => container.cpus(),
            n => n,
        };
        ThreadSizes {
            request: per_cpu(keys::THREADS_REQUEST),
            crypto: per_cpu(keys::THREADS_CRYPTO),
            blocking: read(keys::THREADS_BLOCKING).max(1),
            crypto_queue: read(keys::THREADS_CRYPTO_QUEUE_LIMIT).max(1),
        }
    }

    /// The runtime these sizes ask for.
    #[tracing::instrument(level = "debug")]
    pub fn runtime(&self) -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(self.request)
            .max_blocking_threads(self.blocking)
            .thread_name("request")
            .enable_all()
            .build()
    }
}
