// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TRANSACTION IDENTIFIERS OF THIS API (`authn/authn_transactions.ts`,
//! `AuthnApi.transactions()` and `redeemIfMarked()`, #2447). The caller is
//! the browser's sign-on session, which a browser has before anybody has
//! signed in to it.

use serde_json::{json, Value as Json};
use sts_authn::ports::Request;
use sts_transactions::{presented, Ask, Caller, Refusal};

use crate::door::{Arrived, AuthnApi, SESSION_COOKIE};
use crate::flow::{Answer, Call};
use crate::model;
use crate::operations::{Handler, Operation};

/// `AuthnTransactions.ARRIVAL`: whose a browser's session is before anybody
/// signed in.
const ARRIVAL: &str = "urn:iya:sts:arrival";

fn refused(refusal: &Refusal, registry: bool) -> Answer {
    let mut body = refusal.body();
    body["error_description"] = json!(refusal.sentence);
    let mut answer = Answer::json(refusal.status, body).marked(refusal.code);
    answer.registry = registry;
    for (name, value) in refusal.headers() {
        answer.headers.push((name.to_string(), value));
    }
    answer
}

impl AuthnApi {
    /// `cookieCaller()`: the session behind the browser's cookie, or nobody,
    /// who is given no identifier and redeems none. The sign-out's and
    /// GNAP's pages ask the same.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cookie_caller(&self, request: &Request) -> Caller {
        let held = self
            .signin
            .sessions
            .cookie_session(Some(request), SESSION_COOKIE);
        let Some((sid, session)) = held.filter(|(id, _)| !id.is_empty()) else {
            return Caller::default();
        };
        let subject = session
            .get("subjectId")
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(ARRIVAL);
        Caller {
            sub: subject.to_string(),
            realm: sts_core::realm::current_id(),
            sid,
            ..Caller::default()
        }
    }

    async fn enforce(
        &self,
        op: &Operation,
        arrived: &Arrived,
        call: &Call,
    ) -> Result<(), Answer> {
        let caller = self.cookie_caller(&call.request);
        let ask = Ask {
            document: "authn",
            operation: op.id,
            method: &arrived.method,
            headers: &arrived.headers,
            caller: Some(&caller),
        };
        self.transactions
            .enforce(&ask)
            .await
            .map_err(|refusal| refused(&refusal, true))
    }

    /// Redeems a marked operation's identifier: `Ok` and it may run.
    ///
    /// The binding of the request and its body are asked first where it
    /// carries one, so another site's page or a malformed body cannot spend
    /// it; the operation asks both again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn redeem_if_marked(
        &self,
        op: &Operation,
        arrived: &Arrived,
        call: &Call,
    ) -> Result<(), Answer> {
        if op.method == "GET"
            || op.handler == Handler::Transactions
            || sts_core::transactions::declared("authn", op.id).is_none()
        {
            return Ok(());
        }
        if !presented(&arrived.headers).is_empty() {
            self.bound(arrived, &call.request)?;
            if model::body_schema(op).is_some() {
                self.body_of(arrived, op)?;
            }
        }
        self.enforce(op, arrived, call).await
    }

    /// `transactions()`: the five operations themselves.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn transactions_door(
        &self,
        op: &Operation,
        arrived: &Arrived,
        call: &Call,
    ) -> Answer {
        if let Err(refused) = self.bound(arrived, &call.request) {
            return refused;
        }
        let mut body = Json::Null;
        if model::body_schema(op).is_some() {
            body = match self.body_of(arrived, op) {
                Ok(body) => Json::Object(body),
                Err(refused) => return refused,
            };
        }
        let caller = self.cookie_caller(&call.request);
        let caller = Some(&caller);
        let answered = match op.id {
            "postAuthnTransactions" => {
                self.transactions.create("authn", caller, &body, &[]).await
            }
            "postAuthnTransactionsStatus" => {
                self.transactions.status(caller, &body).await
            }
            "postAuthnTransactionsRevoke" => {
                self.transactions.revoke(caller, &body).await
            }
            _ => match self.enforce(op, arrived, call).await {
                Ok(()) => Ok(json!({ "ok": true })),
                Err(refused) => return refused,
            },
        };
        match answered {
            Ok(body) => Answer::json(200, body),
            Err(refusal) => refused(&refusal, false),
        }
    }
}
