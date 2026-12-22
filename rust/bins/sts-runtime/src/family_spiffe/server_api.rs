// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SPIRE SERVER API (`spiffe/spiffe_api.ts`), one file for each group
//! of its services: `server_entries`, `server_agents`, `server_bundles` and
//! `server_svids`. Who may call a method was settled before one runs
//! (`calls::Method`).

use std::sync::Arc;

use sts_spiffe::authority::SpiffeAuthority;
use tonic::{Request, Response, Status};

use super::caller::{Caller, Surface};
use super::calls::{Fault, Method};
use super::ports::ambient;
use super::Spiffe;

pub type Answer<T> = Result<Response<T>, Status>;

/// Every service of the API, for whichever realm the call runs in.
#[derive(Clone)]
pub struct ServerApi(pub Arc<Spiffe>);

impl ServerApi {
    /// A method of the API by its name, `Entry.GetEntry`.
    // A hot path, a constructor: no span.
    pub(super) fn method(&self, name: &'static str) -> Method {
        Method {
            spiffe: self.0.clone(),
            surface: Surface::Server,
            name,
        }
    }

    /// A method that reads and writes the directory and the stores and
    /// neither signs nor waits: all of it on one blocking thread.
    #[tracing::instrument(level = "debug", skip(self, request, work))]
    pub(super) async fn ask<Q, A>(
        &self,
        name: &'static str,
        request: Request<Q>,
        work: impl FnOnce(&Spiffe, &Caller, Q) -> Result<A, Fault> + Send + 'static,
    ) -> Answer<A>
    where
        Q: Send + 'static,
        A: Send + 'static,
    {
        self.method(name)
            .unary(request, move |call, asked| async move {
                let caller = call.caller.clone();
                call.spiffe.book(move |me| work(me, &caller, asked)).await
            })
            .await
    }

    /// A method that is always refused, and why.
    #[tracing::instrument(level = "debug", skip(self, request, fault))]
    pub(super) async fn never<Q, A>(
        &self,
        name: &'static str,
        request: Request<Q>,
        fault: Fault,
    ) -> Answer<A>
    where
        Q: Send + 'static,
        A: Send + 'static,
    {
        self.method(name)
            .unary(request, move |_, _| async move { Err(fault) })
            .await
    }
}

impl Spiffe {
    /// The ambient realm's trust domain and the authority that holds it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn domain(
        &self,
    ) -> Result<(String, &Arc<SpiffeAuthority>), String> {
        let authority = self.authority()?;
        Ok((authority.trust_domain(&ambient())?, authority))
    }

    /// One piece of work on the directory and the stores, on a blocking
    /// thread and in the caller's realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn book<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Spiffe) -> Result<T, Fault> + Send + 'static,
    ) -> Result<T, Fault> {
        let (me, one) = (self.clone(), sts_core::realm::current());
        let run = move || sts_core::realm::run_sync(one, || work(&me));
        let done = self.threads.blocking.run(run).await;
        done.unwrap_or_else(|e| Err(e.to_string().into()))
    }
}
