// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The fixed numbers and names (`uma/properties.ts`). None is a setting.

/// The application whose declared scope the protection API is asked with.
pub const API_OBJECT: &str = "sts-uma-protection-api";
/// Federated Authorization section 1.3: what a protection API token carries.
pub const SCOPE: &str = "uma_protection";
/// The grant a resource server's application holds for it.
pub const API_GRANT: &str = "urn:sts:uma-protection-api:uma_protection";
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
/// The one `claim_token_format` read here.
pub const ID_TOKEN_FORMAT: &str =
    "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
/// What an audit row and the sign-in screen call it.
pub const PROTOCOL: &str = "UMA 2.0";

pub const BASE_PATH: &str = "/uma";
pub const RREG_PATH: &str = "/uma/rreg";
pub const PERM_PATH: &str = "/uma/perm";
pub const CLAIMS_PATH: &str = "/uma/claims";
pub const METADATA_PATH: &str = "/.well-known/uma2-configuration";

pub const MAX_SCOPE_LENGTH: usize = 256;
pub const MAX_NAME_LENGTH: usize = 512;
pub const MAX_TYPE_LENGTH: usize = 512;
pub const MAX_DESCRIPTION_LENGTH: usize = 4096;
pub const MAX_ICON_URI_LENGTH: usize = 2048;
/// How many permissions one ticket is asked for with.
pub const MAX_PERMISSIONS: usize = 100;
/// How often what is past its life is taken out.
pub const JOB_EVERY_MS: f64 = 600_000.0;
/// How long a client waits before it asks again about a pending request.
pub const POLL_INTERVAL_S: i64 = 5;
/// How long an owner's approval of one request stands.
pub const APPROVAL_S: i64 = 86_400;
/// The longest search the console takes.
pub const QUERY_MAX: usize = 512;
/// How much longer than its value a claim is held, for clocks that disagree.
pub const CLAIM_SKEW_S: i64 = 120;
