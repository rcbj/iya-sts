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

    /// [`ServerApi::ask`] for a method that changes the registry.
    #[tracing::instrument(level = "debug", skip(self, request, work))]
    pub(super) async fn tell<Q, A>(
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
                let work = move |me: &Spiffe| work(me, &caller, asked);
                call.spiffe.change(work).await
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
    ///
    /// THE UNIT OF WORK GOES WITH IT. The blocking threads carry none of
    /// their own accord, and what is written outside the unit stands when
    /// the unit is undone.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn book<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Spiffe) -> Result<T, Fault> + Send + 'static,
    ) -> Result<T, Fault> {
        let (me, one) = (self.clone(), sts_core::realm::current());
        let unit = sts_core::unit::carried();
        let run = move || sts_core::realm::run_sync(one, || work(&me));
        let run = move || {
            let Some(around) = unit else {
                return run();
            };
            let (mut run, mut done) = (Some(run), None);
            around(&mut || done = run.take().map(|run| run()));
            done.unwrap_or_else(|| {
                Err("the work was not run in its operation".to_string().into())
            })
        };
        let done = self.threads.blocking.run(run).await;
        done.unwrap_or_else(|e| Err(e.to_string().into()))
    }

    /// [`Spiffe::book`] for work that makes, changes or removes an entry, an
    /// agent, a bundle or a join token: one operation at a time, to its end.
    /// ONCE IN AN OPERATION, which would otherwise wait for itself, and
    /// nothing after it may need a crypto thread: an administrator's act
    /// waits for its turn on one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn change<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Spiffe) -> Result<T, Fault> + Send + 'static,
    ) -> Result<T, Fault> {
        let turn = self.directory.turn.clone().lock_owned().await;
        let done = self.book(work).await;
        sts_core::unit::hold(turn);
        done
    }
}
