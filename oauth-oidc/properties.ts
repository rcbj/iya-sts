// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of oauth-oidc/. One leaf
// class, static fields, requiring nothing, so a require of it
// moves no route and closes no cycle. It has no function, so
// it has no Entering/Leaving pair: one would be a debug line
// nothing calls.
//
// A field is a number the source used to spell at the use. It
// is not a setting (those stay rows of common/config.js) and
// not an error code (those stay common/error_codes.js).
// 0, 1, -1 and a numeric radix stay at the use. The module that
// published a name keeps publishing it, assigned from here.
//

class OauthOidcProperties {
  // oauth-oidc/oauth2.ts: the Retry-After of a `temporarily_unavailable`
  // that names no time of its own, in seconds
  static readonly RETRY_AFTER_S = 5;
  // oauth-oidc/access_token_status.ts
  static readonly LIST_SIZE = 16777216;
  // oauth-oidc/access_token_status.ts
  static readonly CLAIM_SKEW_MS = 60 * 1000;
  // oauth-oidc/access_token_status.ts
  static readonly ALLOCATION_ATTEMPTS = 32;
  // oauth-oidc/access_token_status.ts
  static readonly BLOCK_SIZE = 1024;
  // oauth-oidc/access_token_status.ts
  static readonly BLOCK_USE_MS = 5 * 60 * 1000;
  // oauth-oidc/access_token_status.ts
  static readonly BLOCK_ATTEMPTS = 32;
  // oauth-oidc/access_token_status.ts
  static readonly MAX_SIGNED = 1024;
  // oauth-oidc/authorization_details.ts
  static readonly MAX_CACHED_DEFINITIONS = 512;
  // oauth-oidc/authorization_revocation.ts
  static readonly SLICE = 100;
  // oauth-oidc/authorization_revocation.ts
  static readonly SLICE_CLAIM_MS = 2 * 60 * 1000;
  // oauth-oidc/authorization_revocation.ts: the most rows of one client name
  // read to say how many tokens it holds.
  static readonly HELD_ROWS_MAX = 1000;
  // oauth-oidc/authorization_revocation.ts
  static readonly DRAIN_EVERY_MS = 5000;
  // oauth-oidc/authorization_revocation.ts
  static readonly RETRY_BASE_MS = 5000;
  // oauth-oidc/authorization_revocation.ts
  static readonly RETRY_MAX_MS = 5 * 60 * 1000;
  // oauth-oidc/authorization_revocation.ts
  static readonly CHANGE_MARGIN_MS = 60 * 1000;
  // oauth-oidc/authorization_revocation.ts
  static readonly SCAN_PAGES_PER_RUN = 20;
  // oauth-oidc/authorization_revocation.ts: about how many token records one
  // slice reads before the next run goes on from there
  static readonly ROWS_PER_SLICE = 10000;
  // oauth-oidc/authorization_servers.ts
  static readonly MAX_PROFILES = 200;
  // oauth-oidc/backchannel_logout.ts
  static readonly EXPIRY_MARGIN_S = 5;
  // oauth-oidc/ciba.ts and others
  static readonly RETENTION_MS = 60 * 60 * 1000;
  // oauth-oidc/claims_providers.ts
  static readonly HOLDER_SLICE = 50;
  // oauth-oidc/claims_providers.ts
  static readonly FLOW_TTL_MS = 10 * 60 * 1000;
  // oauth-oidc/claims_providers.ts
  static readonly REFRESH_AHEAD_MS = 5 * 60 * 1000;
  // oauth-oidc/client_jwks.js
  static readonly MAX_CACHED_KEY_SETS = 256;
  // oauth-oidc/issuer_metadata.ts: the documents one realm holds. A realm
  // has at most a hundred registrations.
  static readonly MAX_CACHED_ISSUER_METADATA = 128;
  // oauth-oidc/consent_screen.ts
  static readonly CONSENT_TTL_MS = 10 * 60 * 1000;
  // oauth-oidc/did_claim.ts
  static readonly LOG_EVERY_MS = 10 * 60 * 1000;
  // oauth-oidc/did_claim.ts
  static readonly LOG_KEYS_MAX = 1000;
  // oauth-oidc/dpop.ts
  static readonly IAT_SKEW_SECONDS = 300;
  // oauth-oidc/dpop.ts
  static readonly NONCE_TTL_SECONDS = 300;
  // oauth-oidc/fapi.js
  static readonly FAPI2_MIN_EC_BITS = 224;
  // oauth-oidc/fapi.js
  static readonly FAPI2_MAX_CODE_LIFETIME_S = 60;
  // oauth-oidc/fapi.js
  static readonly FAPI2_MAX_REQUEST_URI_LIFETIME_S = 599;
  // oauth-oidc/fapi.js
  static readonly FAPI2_MAX_FUTURE_S = 60;
  // oauth-oidc/fapi.js
  static readonly MAX_REQUEST_OBJECT_LIFETIME_S = 3600;
  // oauth-oidc/fapi.js
  static readonly MAX_REQUEST_OBJECT_AGE_S = 3600;
  // oauth-oidc/fapi.js
  static readonly MIN_RSA_BITS = 2048;
  // oauth-oidc/fapi.js
  static readonly MIN_EC_BITS = 160;
  // oauth-oidc/fapi.js
  static readonly MAX_UNBOUND_ACCESS_TOKEN_S = 600;
  // oauth-oidc/oauth2.ts
  static readonly SIGNED_METADATA_TTL_MS = 60 * 1000;
  // oauth-oidc/oauth2.ts
  static readonly MAX_SIGNED_METADATA = 64;
  // oauth-oidc/oauth2.ts
  static readonly AUTH_CODE_TTL_MS = 5 * 60 * 1000;
  // oauth-oidc/oauth2.ts
  static readonly MAX_REQUESTED_CLAIMS = 64;
  // oauth-oidc/oauth2.ts
  static readonly CONCURRENT_REDEMPTION_WAIT_MS = 5000;
  // oauth-oidc/oauth2.ts
  static readonly CONCURRENT_REDEMPTION_POLL_MS = 50;
  // oauth-oidc/oauth21.js
  static readonly MAX_CODE_TTL_MS = 10 * 60 * 1000;
  // oauth-oidc/oauth2_bcp.js
  static readonly TRANSACTION_TTL_MS =
    10 * 60 *
                           1000;
  // oauth-oidc/oauth2_bcp.js
  static readonly MAX_TRANSACTIONS = 500;
  // oauth-oidc/oauth2_bcp.js
  static readonly MAX_REFRESH_TOKENS = 2000;
  // oauth-oidc/oauth2_monitor.ts
  static readonly MAX_KEYS = 50;
  // oauth-oidc/oauth2_monitor_console.ts
  static readonly MAX_LIMIT = 500;
  // oauth-oidc/oauth2_monitor_console.ts
  static readonly DEFAULT_LIMIT = 50;
  // oauth-oidc/oauth_grant_signals.ts
  static readonly ANNOUNCED_CAP = 5000;
  // oauth-oidc/opaque_access_token.ts
  static readonly HANDLE_BYTES = 32;
  // oauth-oidc/opaque_access_token.ts
  static readonly COLLISION_TRIES = 3;
  // oauth-oidc/grant_management.ts: past the longest token a client can be
  // given (2592000 s), so a revoked grant's mark outlives them all
  static readonly ENDED_GRANT_KEEP_S = 31 * 86400;
  // oauth-oidc/grant_management.ts
  static readonly ENDED_GRANT_SWEEP_MS = 60000;
  // oauth-oidc/par.ts
  static readonly REFERENCE_BYTES = 32;
  // oauth-oidc/request_object.ts
  static readonly MAX_CACHED_REQUEST_URIS = 256;
  // oauth-oidc/step_up.ts
  static readonly MAX_AGE_LIMIT = 315360000;
  // oauth-oidc/authorization_servers.ts: one change of a profile is claimed
  // for longer than another node can take to read it, and who comes second
  // waits for it CHANGE_READS times CHANGE_READ_MS.
  static readonly PROFILE_CHANGE_CLAIM_MS = 5 * 60 * 1000;
  static readonly PROFILE_CHANGE_READS = 20;
  static readonly PROFILE_CHANGE_READ_MS = 100;
  // A deleted profile's marker, kept past any copy older than the deletion.
  static readonly PROFILE_MARKER_KEPT_MS = 24 * 60 * 60 * 1000;
  // How often a client asking for a deleted name refreshes its marker.
  static readonly PROFILE_MARKER_ASKED_MS = 60 * 60 * 1000;
  // oauth-oidc/transaction_token_context.ts: the longest object a caller may
  // add to a Transaction Token, and how deep it may be.
  static readonly TXN_CONTEXT_BYTES = 4096;
  static readonly TXN_CONTEXT_DEPTH = 5;
  // oauth-oidc/transaction_token.ts: the most replacements of one transaction
  // whatever a policy says, because each adds a client to the token.
  static readonly TXN_REPLACEMENTS = 32;
  // oauth-oidc/self_signed_subject.ts: how old a self-signed subject token
  // may be, and how long it may live.
  static readonly SELF_SIGNED_AGE_S = 300;
  // oauth-oidc/agent_platform_grant.ts: the longest text claim read, and the
  // longest assertion where oauth2.jwtBearerMaxLifetimeS sets no limit.
  static readonly PLATFORM_CLAIM_MAX = 1024;
  static readonly PLATFORM_ASSERTION_MAX_S = 3600;
  // oauth-oidc/identity_assertion_issue.ts: how long an issued identity
  // assertion lives. The ID Token or refresh token it was made from may
  // shorten it.
  static readonly ID_JAG_LIFE_S = 300;
  // The same file: the `typ` of an RFC 10092 grant. The RFC names none; it is
  // explicit so that nothing here or elsewhere takes the grant for an ID Token.
  static readonly JWT_GRANT_TYP = 'authorization-grant+jwt';
  // oauth-oidc/workload_grant_issue.ts: how long an issued workload grant
  // lives, which the subject token may shorten, and its longest nickname.
  static readonly WAG_LIFE_S = 300;
  static readonly WAG_NICKNAME_MAX = 64;
  // oauth-oidc/agent_platform_grant.ts: the `error_uri` of a refused
  // workload grant. The public site has a folder for each release line.
  static readonly WAG_HELP_URI = 'https://rcbj.github.io/iya-sts/v1.3.x/' +
    'agent-tokens.html#when-a-workload-grant-is-refused';
  // oauth-oidc/authorization_servers.ts: how many identity providers one
  // Resource Authorization Server may trust, how many scopes or resources
  // its policy may name, and how long one of those strings may be.
  static readonly RESOURCE_ISSUERS_MAX = 16;
  static readonly RESOURCE_VALUES_MAX = 32;
  static readonly RESOURCE_TEXT_MAX = 2048;
  // How many RFC 9728 protected resources one Resource Authorization
  // Server may publish. Absent or empty publishes nothing.
  static readonly PROTECTED_RESOURCES_MAX = 32;
  // oauth-oidc/identity_assertion_targets.ts: how many authorization servers
  // one issuing server records, and how many clients each names.
  static readonly TARGETS_MAX = 256;
  static readonly TARGET_CLIENTS_MAX = 256;
  // oauth-oidc/continuation_register.ts: the random bits of a continuation
  // handle, and the longest path one is followed up.
  static readonly CONTINUATION_BITS = 256;
  static readonly CONTINUATION_HOPS_MAX = 1024;
  // oauth-oidc/identity_continuation.ts: the longest an Identity Continuation
  // Assertion may live, and the most clocks may differ over one.
  static readonly CONTINUATION_LIFE_S = 300;
  static readonly CONTINUATION_SKEW_S = 60;
  // The same file: how long a first use holds its workload and its place, a
  // day, and the longest name an agent made there is given.
  static readonly PLATFORM_FIRST_USE_MS = 10 * 60 * 1000;
  static readonly PLATFORM_LABEL_MAX = 128;
  static readonly DAY_MS = 24 * 60 * 60 * 1000;
  // oauth-oidc/issuer_authorization_policy.ts: what its draft makes every
  // reader accept, and the clock difference it allows
  static readonly POLICY_BYTES_MAX = 64 * 1024;
  static readonly POLICY_ISSUERS_MAX = 100;
  static readonly POLICY_DEPTH = 16;
  static readonly POLICY_SKEW_MS = 5 * 60 * 1000;
  // oauth-oidc/domain_authorized_issuer.ts: section 8's limits. A policy is
  // used for an hour where nothing says how long, never under a minute, an
  // hour longer when a lookup fails, and never a day after it was fetched
  static readonly POLICY_DEFAULT_MS = 60 * 60 * 1000;
  static readonly POLICY_LEAST_MS = 60 * 1000;
  static readonly POLICY_STALE_MS = 60 * 60 * 1000;
  static readonly POLICY_AGE_MS = 24 * 60 * 60 * 1000;
  static readonly POLICY_INSECURE_S = 60 * 60;
  static readonly POLICY_NONE_MS = 5 * 60 * 1000;
  static readonly POLICY_FAILURE_MS = 60 * 1000;
  // The same file, and federated_issuer.ts: section 9.10's limits, of one
  // process
  static readonly POLICIES_HELD = 1000;
  static readonly POLICY_LOOKUPS_AT_ONCE = 16;
  static readonly POLICY_LOOKUPS_OF_ONE = 10;
  static readonly POLICY_LOOKUPS_A_MINUTE = 300;
  static readonly CHAIN_LOOKUPS_A_MINUTE = 600;
  // oauth-oidc/assertion_issuer_trust.ts: the most lookups of one request
  static readonly TRUST_FETCHES_MAX = 20;
  // oauth-oidc/oauth2.ts: the characters of an approved transaction's token
  // `jti` taken from its binding digest, as many as a random one has.
  static readonly APPROVED_JTI_LENGTH = 22;
  // The most clients a token may descend from besides its own (#3426),
  // `sts_origin_clients`: each is one keyed read at every use.
  static readonly ORIGIN_CLIENTS_MAX = 16;
  // oauth-oidc/oauth2.ts: the most path segments of an approved
  // transaction's resource that `transactionService()` walks up to find its
  // service. A deeper resource is its own service.
  static readonly TRANSACTION_SEGMENTS_MAX = 32;
  // oauth-oidc/client_id_url.ts: the longest client_id read as the URL of a
  // Client ID Metadata Document, which is the longest client_id the key
  // prefetch reads.
  static readonly CLIENT_ID_URL_MAX = 512;
  // oauth-oidc/client_id_metadata.ts: how long one fetch of a document may
  // take, since a person's browser or a token request waits for it.
  static readonly CLIENT_DOCUMENT_FETCH_MS = 5000;
  // The same file: how long a request waits for another process that is
  // fetching the same document, and how often it looks.
  static readonly CLIENT_DOCUMENT_WAIT_MS = 7000;
  static readonly CLIENT_DOCUMENT_POLL_MS = 100;
  // The same file: how long a document that was valid is still used while
  // its host cannot be reached, and how long before it is asked again.
  static readonly CLIENT_DOCUMENT_STALE_MS = 24 * 60 * 60 * 1000;
  static readonly CLIENT_DOCUMENT_RETRY_MS = 60 * 1000;
  /** The grain of a token's `iat`, which is a whole second. */
  static readonly IAT_GRAIN_MS = 1000;
  // The same file: how many documents one host may be asked for in a minute
  // by one realm, every node counted together.
  static readonly CLIENT_DOCUMENT_HOST_LIMIT = 60;
  // The same file, for clients no administrator listed (#3716): how many
  // documents one caller's address may have fetched in a minute, and how much
  // of oauth2.clientIdMetadataMaxClients they may fill between them.
  static readonly CLIENT_DOCUMENT_UNLISTED_LIMIT = 120;
  static readonly CLIENT_DOCUMENT_UNLISTED_SHARE = 0.75;
  // What a person's Deny on the consent screen is recorded under, before the
  // scopes' digest (#3716), so that the authorization endpoint can tell a
  // refusal the person gave from a `consent_error` a link carried. A digest
  // is base64url after `scope:`, and neither holds this prefix's `!`.
  static readonly CONSENT_REFUSED_PREFIX = 'refused!';
  // The bits of the one-time tag a consent screen's round trip carries
  // (`consent_answer`, #3716), which an Allow or a Deny is recorded under
  // beside the scopes' digest, so that only the request that showed the
  // screen spends it.
  static readonly CONSENT_ANSWER_BITS = 128;
  // The same file: how long a client registered from a document is kept
  // after its document was last fetched, how often the clean-up job looks,
  // and how many it removes between two turns of the event loop.
  static readonly CLIENT_DOCUMENT_IDLE_MS = 90 * 24 * 60 * 60 * 1000;
  static readonly CLIENT_DOCUMENT_UNLISTED_IDLE_MS = 30 * 24 * 60 * 60 * 1000;
  static readonly CLIENT_DOCUMENT_CLEANUP_MS = 6 * 60 * 60 * 1000;
  static readonly CLIENT_DOCUMENT_REMOVE_SLICE = 20;
  // The same file: the largest logo it copies, and its longest side.
  static readonly CLIENT_LOGO_BYTES = 128 * 1024;
  static readonly CLIENT_LOGO_SIDE = 1024;
  // oauth-oidc/client_id_service.ts: how many documents one realm publishes.
  static readonly CLIENT_DOCUMENTS_PUBLISHED = 500;
}
export = OauthOidcProperties;
