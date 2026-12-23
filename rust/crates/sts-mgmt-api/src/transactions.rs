// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TRANSACTION IDENTIFIERS OF THIS API (`mgmt-api/admin_transactions.ts`
//! and `AdminApi.redeemTransaction()`, #2447): the five operations that give
//! one out, say what became of it and take it back, and the check of every
//! marked operation, which is the last thing asked before it acts.

use axum::http::{HeaderName, HeaderValue};
use axum::response::Response;
use serde_json::json;
use sts_core::errors::codes;
use sts_transactions::{Ask, Caller, Refusal};

use crate::operations::{Kind, OperationRow};
use crate::router::{send_as, Admitted, Asked, Services, Wanted};
use crate::routing::{handler_of, Handler};
use crate::setup::Answered;

/// `AdminTransactions.callerOf()`: who the registry binds an identifier to.
/// With the gate open nobody was asked who they are, and nobody is given
/// one.
fn caller_of(services: &Services, admitted: &Admitted) -> Caller {
    let Some(caller) = admitted.caller.as_deref() else {
        return Caller::default();
    };
    let program = caller.kind == "application"
        || services
            .gate_ports
            .is_service_account(&caller.realm, &caller.name);
    Caller {
        sub: caller.sub.clone(),
        realm: caller.realm.clone(),
        client_id: caller.client_id.clone(),
        scopes: caller.scopes.clone(),
        jti: caller.claims["jti"].as_str().unwrap_or("").to_string(),
        sid: String::new(),
        program,
    }
}

/// `registry` where the refusal is a marked operation's, and not one of the
/// registry's own operations'.
fn refused(
    asked: &Asked,
    row: &'static OperationRow,
    refusal: &Refusal,
    registry: bool,
) -> Response {
    let mut response = send_as(
        &asked.method,
        row.path,
        Some(row),
        Answered {
            status: refusal.status,
            body: refusal.body(),
            code: Some(refusal.code),
        },
        registry,
    );
    for (name, value) in refusal.headers() {
        if let Ok(value) = HeaderValue::from_str(&value) {
            response
                .headers_mut()
                .insert(HeaderName::from_static(name), value);
        }
    }
    response
}

/// The registry's part of a request nothing else refused: `None` and it may
/// act, or the answer.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn step(
    services: &Services,
    asked: &Asked,
    admitted: &Admitted,
) -> Option<Response> {
    let Wanted::Operation(row) = admitted.wanted else {
        return None;
    };
    if asked.method != axum::http::Method::POST {
        return None;
    }
    // One this runtime does not answer spends no identifier.
    let handler = handler_of(row.operation)?;
    let registry = &services.transactions;
    let own = handler == Handler::Transactions;
    if own {
        let caller = caller_of(services, admitted);
        let (caller, body) = (Some(&caller), &admitted.body);
        let answered = match row.id {
            "postAdminTransactions" => Some(
                registry
                    .create("management", caller, body, &["admin:write"])
                    .await,
            ),
            "postAdminTransactionsStatus" => {
                Some(registry.status(caller, body).await)
            }
            "postAdminTransactionsRevoke" => {
                Some(registry.revoke(caller, body).await)
            }
            _ => None,
        };
        match answered {
            Some(Ok(body)) => return Some(said(asked, row, body)),
            Some(Err(refusal)) => {
                return Some(refused(asked, row, &refusal, false))
            }
            None => {}
        }
    }
    let document = match row.kind {
        Kind::Management => "management",
        Kind::Console => "console",
    };
    // Who is asking is read only where it is asked for: a service account is
    // a read of the directory.
    if sts_core::transactions::declared(document, row.id).is_some() {
        let caller = caller_of(services, admitted);
        let ask = Ask {
            document,
            operation: row.id,
            method: asked.method.as_str(),
            headers: &asked.headers,
            caller: Some(&caller),
        };
        if let Err(refusal) = registry.enforce(&ask).await {
            return Some(refused(asked, row, &refusal, true));
        }
    } else if own {
        // A probe the model no longer marks redeems nothing, and says so.
        tracing::error!("admin-api: {} is not marked by the model.", row.id);
        return Some(unmarked(asked, row));
    }
    own.then(|| said(asked, row, json!({ "ok": true })))
}

fn said(
    asked: &Asked,
    row: &'static OperationRow,
    body: serde_json::Value,
) -> Response {
    let answered = Answered {
        status: 200,
        body,
        code: None,
    };
    send_as(&asked.method, row.path, Some(row), answered, false)
}

fn unmarked(asked: &Asked, row: &'static OperationRow) -> Response {
    let answered = Answered {
        status: 503,
        body: json!({
            "ok": false,
            "errors": ["The transaction registry could not be reached."],
            "error": "transaction_unavailable",
        }),
        code: Some(codes::STS_TXN_0014),
    };
    send_as(&asked.method, row.path, Some(row), answered, true)
}
