// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/status-lists/access-tokens` and `/status-lists`: what a resource server
//! that verifies access tokens on its own reads
//! ([`crate::access_token_status`]). They are the authorization server's in
//! Node. They are answered here because a credential's status list is
//! negotiated, cached and refused in the same way.

use axum::response::Response;
use serde_json::json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_oid4vc::status_codec::CWT_TYPE;

use super::{answer, plain, Arrived, Vc};

const JWT: &str = "application/statuslist+jwt";

impl Vc {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn access_token_lists(&self, asked: &Arrived) -> Response {
        let lists = &self.shared.deps.oauth.token_status;
        let kept = format!("max-age={}", lists.ttl_s());
        let body = json!({ "status_lists": [lists.list_uri(&asked.base)] });
        let headers = [("cache-control", kept.as_str())];
        answer(200, "application/json", &headers, body.to_string(), true)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn access_token_list(&self, asked: &Arrived) -> Response {
        if asked.param("time").is_some() {
            let said = "This authorization server keeps no historical \
                        access-token status lists \
                        (draft-ietf-oauth-status-list section 8.4).\n";
            return plain(501, Some(codes::STS_OAUTH_0819), &[], said);
        }
        // Section 8.1: the JWT unless `Accept` names the CWT before it.
        let accept = asked.header("accept");
        let cwt = match (accept.find(CWT_TYPE), accept.find(JWT)) {
            (Some(cwt), Some(jwt)) => cwt < jwt,
            (cwt, _) => cwt.is_some(),
        };
        let lists = self.shared.deps.oauth.token_status.clone();
        let packing = lists.clone();
        let packed = self
            .shared
            .waiting(asked.address.clone(), move || packing.pack())
            .await
            .and_then(|made| made);
        let made = match packed {
            Ok(packed) => lists.token(&asked.base, packed, cwt).await,
            Err(why) => Err(why),
        };
        match made {
            Ok(token) => {
                let kept = format!("max-age={}", lists.ttl_s());
                let headers =
                    [("cache-control", kept.as_str()), ("vary", "Accept")];
                let kind = if cwt { CWT_TYPE } else { JWT };
                answer(200, kind, &headers, token, !cwt)
            }
            Err(why) => {
                tracing::error!(
                    "{}access_token_status: the access-token status list \
                     could not be served: {why}",
                    tag(codes::STS_OAUTH_0818)
                );
                let said = "The access-token status list could not be built.\n";
                plain(500, Some(codes::STS_OAUTH_0818), &[], said)
            }
        }
    }
}
