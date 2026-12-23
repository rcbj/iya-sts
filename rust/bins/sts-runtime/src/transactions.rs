// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The transaction registry of this process (`sts-transactions`): one, over
//! the store every realm and every node shares.

use std::sync::Arc;

use sts_audit::AuditLog;
use sts_core::settings::Settings;
use sts_oauth::minted::TokenRegister;
use sts_store::persistence::Persistence;
use sts_store::windows::StoreWindows;
use sts_store::Driver;
use sts_transactions::{Parts, TokenSessions, Transactions};

/// `sessionIdOfJti()`: the token register's row says which sign-on session a
/// token was issued in.
struct RegisterSessions(Arc<TokenRegister>);

impl TokenSessions for RegisterSessions {
    fn session_of(&self, realm: &str, jti: &str) -> String {
        self.0
            .get(realm, jti)
            .and_then(|row| row["sessionId"].as_str().map(str::to_string))
            .unwrap_or_default()
    }
}

/// The registry, over the store's own rows where there is a database.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn registry(
    driver: Option<Arc<dyn Driver>>,
    settings: &Arc<Settings>,
    persistence: &Arc<Persistence>,
    tokens: &Arc<TokenRegister>,
    audit: &Arc<AuditLog>,
) -> Arc<Transactions> {
    Transactions::new(Parts {
        driver,
        settings: settings.clone(),
        windows: Arc::new(StoreWindows::new(persistence)),
        sessions: Arc::new(RegisterSessions(tokens.clone())),
        audit: audit.clone(),
        now: Arc::new(sts_transactions::now_ms),
    })
}
