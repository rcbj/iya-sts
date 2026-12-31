// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of common/. One leaf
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

class CommonProperties {
  // common/access_limits.ts
  static readonly FRACTION_DIGITS = 6;
  // common/access_limits.ts
  static readonly MAX_RECEIVERS = 64;
  // common/access_limits.ts
  static readonly MAX_RECEIVER_LENGTH = 512;
  // common/access_limits.ts
  static readonly AVERAGE_MONTH_S = 2629746;
  // common/account_review.ts
  static readonly BACKFILL_EVERY_MS = 60 * 60 * 1000;
  // common/account_review.ts and others
  static readonly SHARDS = 32;
  // common/account_review.ts
  static readonly SPREAD_DAYS = 28;
  // common/account_review.ts
  static readonly LOOKUPS_PER_PAGE = 400;
  // common/account_review.ts
  static readonly DELETES_PER_RUN = 200;
  // common/account_review.ts and others
  static readonly HELD = 5000;
  // common/account_review.ts
  static readonly REPAIR_MAX = 1000;
  // common/account_review.ts
  static readonly MEMO_MAX = 20000;
  // common/admin_stats.js: the longest protected header a token's signing
  // key id is read from, and the longest key id kept (#1392, rcbj's D4)
  static readonly SIGNED_HEADER_MAX = 4096;
  static readonly SIGNED_KID_MAX = 256;
  // common/admin_stats.js
  static readonly MAX_TOKENS = 5000;
  // common/admin_stats.js
  static readonly MAX_ARTIFACTS = 5000;
  // common/admin_stats.js
  static readonly MAX_CALL_PATHS = 500;
  // common/admin_stats.js
  static readonly MAX_USERS = 2000;
  // common/admin_stats.js
  static readonly MAX_EVENTS_PER_USER = 50;
  // common/admin_stats.js
  static readonly HOLDER_HEADROOM_S = 86400;
  // common/admin_stats.js
  static readonly DETAILS_MAX_BYTES = 2048;
  // common/admin_stats.js
  static readonly CARRIED_MAX = 64;
  // common/admin_stats.js
  static readonly PURGE_SLICE = 500;
  // common/admin_stats.js
  static readonly RECLAIM_EVERY_MS = 60000;
  // common/admin_stats.js
  static readonly SCIM_RECENT = 50;
  // common/admin_stats.js
  static readonly SCIM_MAX_CLIENTS = 200;
  // common/admin_stats.js
  static readonly SUBJECT_NAMES_KEPT_MS = 120000;
  // common/admin_stats.js
  static readonly ISSUED_NEWEST = 500;
  // common/admin_stats.js
  static readonly REVOKE_BATCH = 500;
  // common/applications.js: how long after an application's tokens end a
  // token is still taken to be one issued before (#3426), the margin
  // `oauth-oidc/properties.ts`'s CHANGE_MARGIN_MS is for the same reason.
  static readonly TOKEN_END_MARGIN_MS = 60 * 1000;
  // common/pki.js (ASVS 5.0.0 11.4.3)
  static readonly RSA_MIN_BITS = 2048;
  // common/app_passwords.ts
  static readonly ID_LENGTH = 4;
  // common/app_passwords.ts
  static readonly LENGTH = 30;
  // common/app_passwords.ts: an app password made before 1.3.0
  static readonly EARLIER_LENGTH = 24;
  // common/app_passwords.ts
  static readonly GROUP = 5;
  // common/app_passwords.ts
  static readonly MAX_NAME = 64;
  // common/applications.js
  static readonly MAX_SSF_ALLOWED_ANSWERS = 4096;
  // common/applications.js: the client_id values a token carries where its
  // grant had no client (#3426), as oauth2.ts's `namesNoClient()` lists them.
  static readonly NO_CLIENT_NAMES: string[] =
    ['urn:sts:oid4vci:anonymous-wallet'];
  // common/applications.js
  static readonly NO_CLIENT_PREFIXES: string[] = ['urn:sts:agent-platform:'];
  // common/applications.js
  static readonly ACCESS_TYPE_MAX_LIFETIME_S = 31536000;
  // common/applications.js
  static readonly AUTHORIZATION_DETAILS_DEFINITION_MAX = 65536;
  // common/applications.js
  static readonly ACCESS_TYPE_PATTERN_MAX = 1024;
  // common/applications.js
  static readonly STEP_UP_MAX_AGE_LIMIT = 315360000;
  // common/applications.js
  static readonly MAX_RDN_LENGTH = 64;
  // common/applications.js
  static readonly MAX_LOAD_MEMO = 256;
  // common/applications.js
  static readonly CLIENT_SECRET_SWEEP_SLICE = 50;
  // common/applications.js
  static readonly KERBEROS_CONFLICTS_SAID_MAX = 1000;
  // common/attestation_revocation.ts
  static readonly RECHECK_BATCH = 50;
  // common/attribute_policy.ts
  static readonly MAX_DEFINITIONS = 100;
  // common/audit.js
  static readonly MAX_DETAIL_KEYS = 12;
  // common/audit.js
  static readonly MAX_DETAIL_LENGTH = 200;
  // common/audit.js
  static readonly MAX_SUMMARY_LENGTH = 400;
  // common/audit.js
  static readonly MAX_ACTION_LENGTH = 60;
  // common/audit_export.ts
  static readonly BODY_CAP = 65536;
  // common/branding.ts
  static readonly AA_CONTRAST = 4.5;
  // common/branding.ts
  static readonly LOGO_MIN_SIDE = 16;
  // common/branding.ts
  static readonly LOGO_MAX_SIDE = 2048;
  // common/breached_passwords.ts
  static readonly VERDICT_MS = 5 * 60 * 1000;
  // common/breached_passwords.ts
  static readonly MAX_VERDICTS = 1000;
  // common/breached_passwords.ts: the bundled list of common passwords
  // (#3040), beside the module, one password a line.
  static readonly COMMON_PASSWORDS_FILE = 'common_passwords.txt';
  // common/breached_passwords.ts: the common passwords of 12 characters or
  // more (#3635), product mode's minimum, in the same form.
  static readonly LONG_PASSWORDS_FILE = 'common_passwords_long.txt';
  // common/browser_devices.ts
  static readonly MAX_TOKEN_BYTES = 3900;
  // common/cache_registry.js
  static readonly TALLY_SLICE = 500;
  // common/cell_channel.ts
  static readonly LEAF_LIFETIME_MS = 24 * 60 * 60 * 1000;
  // common/cell_channel.ts
  static readonly CHECK_MS = 60 * 60 * 1000;
  // How long an operation another cell asked waits to have read what its own
  // cell has stored. The cell that asked waits `cells.relayTimeoutMs`: with
  // that set below this, it has given up before a slow read is.
  static readonly CELL_CATCH_UP_MS = 2000;
  // common/cell_channel.ts
  static readonly MAX_OP_BYTES = 1024 * 1024;
  // common/cell_locator.ts
  static readonly TAG_LENGTH = 12;
  // common/cell_locator.ts
  static readonly SAML_HANDLE_TAG_BYTES = 4;
  // common/cert_enrollment.ts
  static readonly MIN_RSA_BITS = 2048;
  // common/cert_enrollment.ts
  static readonly MAX_CREDENTIALS_PER_ENTRY = 10;
  // common/cert_enrollment.ts
  static readonly MAX_EAB_KEYS_KEPT_PER_ENTRY = 50;
  // common/cert_enrollment.ts
  static readonly EAB_CLAIM_TTL_MS = 30 * 24 * 60 * 60 * 1000;
  // common/certificate_details.ts
  static readonly MAX_PATH = 8;
  // common/certificate_trust.ts
  static readonly MAX_PIN_VERDICTS = 1024;
  // common/certificate_trust.ts
  static readonly PIN_VERDICT_MS = 300000;
  // common/claim_locales.ts
  static readonly MAX_LOCALES = 32;
  // common/connect_refusal.ts and others
  static readonly LOG_EVERY_MS = 60 * 1000;
  // common/consent.ts
  static readonly CONSENT_SEARCH_SCAN = 5000;
  // common/consent.ts
  static readonly CONSENT_SCAN_PAGE = 1000;
  // common/cookie_wire.ts
  static readonly HSTS_MAX_AGE = 31536000;
  // common/credential_expiry.ts
  static readonly LOOKBACK_DAYS = 30;
  // common/credential_expiry.ts
  static readonly MAILS_PER_RUN = 1000;
  // common/credential_graph.ts
  static readonly MAX_GENERATIONS = 50;
  // common/credential_signer.js
  static readonly MAX_URIS = 64;
  // common/credential_signer.js
  static readonly MINT_WAIT_MS = 15000;
  // common/credential_signer.js
  static readonly MINT_POLL_MS = 100;
  // common/credentials.ts
  static readonly TOTP_VERDICTS_MAX = 20000;
  // common/crypto.js
  static readonly XML_RSA_FLOOR_LOG_LIMIT = 256;
  // common/crypto.js: the client certificates admitted over a 224-bit hash
  // already announced (#3081)
  static readonly WEAK_HASH_ADMITTED_ENTRIES = 1024;
  // common/crypto.js
  static readonly PEER_RSA_RFC_BITS = 2048;
  // common/crypto.js
  static readonly PBES2_DEFAULT_ITERATIONS = 600000;
  // common/crypto.js
  static readonly PBES2_MIN_ITERATIONS = 1000;
  // common/crypto.js
  static readonly SCRAM_ITERATIONS = 4096;
  // common/crypto.js
  static readonly DECRYPTION_KEY_RSA_MIN_BITS = 2048;
  // common/crypto.js
  static readonly PSKC_MAX_ITERATIONS = 2000000;
  // common/crypto.js
  static readonly SCRYPT_N = 32768;
  // common/crypto.js
  static readonly SCRYPT_R = 8;
  // common/crypto.js
  static readonly SCRYPT_KEYLEN = 32;
  // common/crypto.js
  static readonly SCRYPT_SALT_BYTES = 16;
  // common/crypto.js
  static readonly SCRYPT_MIN_LOG_N = 14;
  // common/crypto.js
  static readonly SCRYPT_MAX_LOG_N = 20;
  // common/crypto.js
  static readonly KEK_IV_BYTES = 12;
  // common/crypto.js
  static readonly KEK_KEY_BYTES = 32;
  // common/crypto.js
  static readonly SIV_KEY_BYTES = 64;
  // common/crypto.js
  static readonly SIV_NONCE_BYTES = 16;
  // common/crypto.js
  static readonly ARGON2_SALT_BYTES = 16;
  // common/crypto.js
  static readonly ARGON2_TAG_BYTES = 32;
  // common/crypto.js
  static readonly ARGON2_VERSION = 19;
  // common/crypto.js
  static readonly DECOY_HASH_LIMIT = 32;
  // common/crypto.js
  static readonly TPM_GENERATED_VALUE = 0xff544347;
  // common/crypto.js
  static readonly TPM_ST_ATTEST_CERTIFY = 0x8017;
  // common/crypto.js
  static readonly RANDOM_TOKEN_MIN_BITS = 128;
  // common/crypto.js
  static readonly MACAROON_MIN_ROOT_KEY_BYTES = 32;
  // common/crypto.js
  static readonly MACAROON_FIELD_IDENTIFIER = 2;
  // common/crypto.js
  static readonly MACAROON_FIELD_VID = 4;
  // common/crypto.js
  static readonly MACAROON_FIELD_SIGNATURE = 6;
  // common/crypto.js
  static readonly MACAROON_MAX_FIELD = 0xffffffff;
  // common/crypto.js
  static readonly MACAROON_MAX_VARINT_BYTES = 5;
  // common/crypto.js
  static readonly BISCUIT_MAX_ARGUMENT = 1024 * 1024;
  // common/crypto.js
  static readonly CERT_MINIMUM_RSA_BITS = 2048;
  // common/crypto.js
  static readonly OPENPGP_MIN_RSA_BITS = 3072;
  // common/crypto.js
  static readonly OPENPGP_MAX_KEY_BYTES = 65536;
  // common/crypto.js
  static readonly OPENPGP_MAX_SIGNED_BYTES = 16384;
  // common/crypto.js
  static readonly SMIME_MIN_RSA_BITS = 2048;
  // common/crypto.js
  static readonly SMIME_GCM_NONCE_BYTES = 12;
  // common/crypto.js
  static readonly SMIME_GCM_ICV_BYTES = 16;
  // common/csp_reports.ts
  static readonly PER_ADDRESS_PER_WINDOW = 60;
  // common/csp_reports.ts
  static readonly MAX_BATCH = 32;
  // common/csp_reports.ts
  static readonly MAX_DIRECTIVES = 64;
  // common/csp_reports.ts
  static readonly MAX_IN_FLIGHT = 8;
  // common/data_key_rotation.ts
  static readonly RESEAL_BATCH = 500;
  // common/data_key_rotation.ts
  static readonly INDEX_BUDGET_MS = 10000;
  // common/data_key_rotation.ts
  static readonly INDEX_CATCHUP_MS = 5 * 60 * 1000;
  // common/database_login.ts
  static readonly INTERVAL_DAYS = 30;
  // common/delegation.js
  static readonly MAX_IDENTIFIERS_PER_KIND = 6;
  // common/delegation.js
  static readonly MAX_TOKEN_ROWS = 250;
  // common/device_attestation.ts
  static readonly TPMA_FIXED_TPM = 0x00000002;
  // common/device_attestation.ts
  static readonly TPMA_FIXED_PARENT = 0x00000010;
  // common/device_attestation.ts
  static readonly TPMA_SENSITIVE_DATA_ORIGIN = 0x00000020;
  // common/device_enrolment.ts
  static readonly NONCE_MIN_BYTES = 8;
  // common/device_enrolment.ts
  static readonly NONCE_MAX_BYTES = 64;
  // common/device_enrolment.ts
  static readonly NONCE_DEFAULT_BYTES = 32;
  // common/agents.ts
  static readonly AGENT_DISPLAY_NAME_MAX = 256;
  // common/agents.ts: purpose, description and a lifecycle reason
  static readonly AGENT_TEXT_MAX = 1024;
  // common/agents.ts: the list's own page, the console's sizes
  static readonly AGENT_PAGE_DEFAULT = 50;
  // common/agents.ts
  static readonly AGENT_PAGE_MAX = 300;
  // common/agents.ts: credentials and attestations kept on one agent
  static readonly AGENT_CREDENTIAL_MAX = 32;
  // common/agents.ts
  static readonly AGENT_ATTESTATION_MAX = 32;
  // common/agents.ts: events kept on one credential
  static readonly AGENT_HISTORY_MAX = 16;
  // common/agents.ts: the attestation text that is hashed and not stored
  static readonly AGENT_ATTESTATION_TEXT_MAX = 4096;
  // common/agents.ts: declared capabilities stored on one agent
  static readonly AGENT_CAPABILITY_MAX = 32;
  // common/agents.ts: one declared capability
  static readonly AGENT_CAPABILITY_ITEM_MAX = 256;
  // common/agents.ts: named operators stored on one agent
  static readonly AGENT_OPERATOR_MAX = 32;
  // common/agents.ts: the agent hosts one agent names (#3695)
  static readonly AGENT_HOST_MAX = 16;
  // common/agent_schemas.ts: the values of each of an agent's two schema
  // attributes and their characters together, when a warning of either is
  // given, one schema a caller registers, and how deep and how many members
  static readonly AGENT_SCHEMA_MAX = 256;
  static readonly AGENT_SCHEMA_TOTAL_MAX = 262144;
  static readonly AGENT_SCHEMA_WARN_PERCENT = 60;
  // Where the versions made for a delegation stop
  static readonly AGENT_SCHEMA_GENERATED_PERCENT = 75;
  static readonly AGENT_SCHEMA_TEXT_MAX = 16384;
  // The resources one generated schema names, and how many versions of one
  // operation are generated before the delegation alone says which.
  static readonly AGENT_SCHEMA_RESOURCES = 32;
  static readonly AGENT_SCHEMA_CLOSED_VERSIONS = 8;
  // Compiled schemas a process keeps
  static readonly AGENT_SCHEMA_CACHE = 256;
  // How often and how long, in milliseconds, a request waits for another
  // one that is storing a version of the same agent
  static readonly AGENT_SCHEMA_WAIT_MS = 100;
  static readonly AGENT_SCHEMA_WAITS = 50;
  // common/agent_delegations.ts: values in one list of a delegation, and the
  // length of one, as the portal's model has them
  static readonly AGENT_DELEGATION_LIST_MAX = 64;
  static readonly AGENT_DELEGATION_VALUE_MAX = 1024;
  // common/devices.ts
  static readonly ANDROID_BATCH = 200;
  // common/devices.ts and others
  static readonly MAX_LABEL = 128;
  // common/enrollment_monitor.ts
  static readonly RECENT = 50;
  // common/fault_boundary.ts
  static readonly MAX_SIGNATURES = 500;
  // common/fault_boundary.ts
  static readonly FULL_LINES = 3;
  // common/forwarded_client_certificate.ts
  static readonly MAX_HEADER = 32768;
  // common/forwarded_client_certificate.ts
  static readonly RECORD_EVERY_MS = 60000;
  // common/hardware_tokens.ts
  static readonly MAX_CREDENTIALS = 64;
  // common/hardware_tokens.ts
  static readonly MAX_EVIDENCE = 16;
  // The shortest one-word maker's name compared without its legal form.
  static readonly MIN_MAKER_LENGTH = 6;
  // How long a loss report has before the entries job finishes it.
  static readonly LOSS_SETTLE_MS = 120000;
  // common/openpgp_attestation.ts: a device has three attested slots.
  static readonly MAX_OPENPGP_STATEMENTS = 3;
  static readonly MAX_OPENPGP_ATTESTATION_CERTS = 8;
  // common/hardware_tokens.ts: how long one run of the job that blocks the
  // devices reported lost before 1.3.0 reads on (#3147)
  static readonly OLD_LOSS_BUDGET_MS = 45000;
  // common/hardware_tokens.ts: the records of one serial number read for the
  // warning that another maker's is in use, since a maker may ship one
  // number on every unit, and how many rows of a page ask at once (#3182)
  static readonly SAME_SERIAL_READ = 20;
  static readonly SAME_SERIAL_AT_ONCE = 4;
  // common/healthcheck_probe.js
  static readonly TIMEOUT_MS = 4000;
  // common/helpers.js
  static readonly REFRESH_TOKEN_SECRET_BYTES = 64;
  // common/helpers.js
  static readonly MULTIPART_MAX_PARTS = 200;
  // common/helpers.js
  static readonly SIGNER_GROUPS_WAIT_MS = 15000;
  // common/helpers.js
  static readonly SIGNER_GROUPS_POLL_MS = 100;
  // common/helpers.js and others
  static readonly CERTIFICATE_WAIT_MS = 5000;
  // common/holder_lock.js
  static readonly TTL_MS = 5 * 60 * 1000;
  // common/holder_lock.js
  static readonly SAFETY_MS = 60 * 1000;
  // common/holder_lock.js
  static readonly LOCK_POLL_MS = 50;
  // common/devices.ts: the lock of a device key being registered
  static readonly DEVICE_LOCK_MS = 60 * 1000;
  static readonly DEVICE_LOCK_SAFETY_MS = 10 * 1000;
  static readonly DEVICE_LOCK_WAIT_MS = 5000;
  static readonly DEVICE_LOCK_KEYS = 32;
  // common/hotp.ts
  static readonly MAX_WINDOW = 100;
  // common/hotp.ts
  static readonly MAX_RESYNC_WINDOW = 1000;
  // common/http2_express.ts
  static readonly SLICE_BYTES = 64 * 1024;
  // common/ida_evidence_retention.ts
  static readonly PEOPLE_PER_RUN = 2000;
  // common/ida_evidence_retention.ts
  static readonly LOOKUPS_PER_RUN = 4000;
  // common/ida_evidence_retention.ts
  static readonly HINTS_HELD = 20000;
  // common/identity_assurance.ts
  static readonly MAX_RECORDS = 16;
  // common/identity_assurance.ts
  static readonly MAX_RECORD_BYTES = 8192;
  // common/identity_assurance.ts
  static readonly MAX_REQUEST_DEPTH = 8;
  // common/identity_assurance.ts
  static readonly MAX_REQUEST_NODES = 256;
  // common/identity_assurance.ts
  static readonly PURPOSE_MIN = 3;
  // common/identity_assurance.ts
  static readonly PURPOSE_MAX = 300;
  // common/image_metadata.ts
  static readonly VP8X_EXIF = 0x08;
  // common/image_metadata.ts
  static readonly VP8X_XMP = 0x04;
  // common/jose_certificate_header.js
  static readonly MATCH_CACHE_LIMIT = 512;
  // common/keystore.js
  static readonly MAX_DERIVED_DEKS = 4096;
  // common/keystore.js
  static readonly DEK_RELOAD_INTERVAL_MS = 2000;
  // common/keystore.js
  static readonly UNWRAPS_AT_ONCE = 8;
  // common/keystore.js
  static readonly DEK_ROWS_AT_ONCE = 4;
  // common/keystore.js
  static readonly GCM_RANDOM_IV_LIMIT = 4294967296 - 16777216;
  // common/keystore.js
  static readonly DEFAULT_ENCRYPTION_BOUND = 2147483648;
  // common/keystore.js
  static readonly DEFAULT_ENCRYPTION_BLOCK = 16384;
  // common/keystore.js
  static readonly USAGE_HIGH_WATER = 0.75;
  // common/keystore.js
  static readonly ADVANCE_MAX = 64;
  // common/keystore.js
  static readonly RESERVATION_SUMMARY_MS = 5 * 60 * 1000;
  // common/keystore.js
  static readonly MAX_DERIVED_DIGEST_KEYS = 64;
  // common/keystore.js
  static readonly BYTE_EQUALS = 61;
  // common/keystore.js
  static readonly BYTE_CR = 13;
  // common/keystore.js
  static readonly BYTE_LF = 10;
  // common/keystore.js
  static readonly APPLY_WAIT_ROUNDS = 3;
  // common/lingering_close.js
  static readonly LINGER_TOTAL_MS = 30000;
  // common/lingering_close.js
  static readonly LINGER_IDLE_MS = 5000;
  // common/loop_slices.js
  static readonly SLICE = 500;
  // common/loop_slices.js: how long eachInTime() holds the loop at a time
  static readonly TURN_MS = 10;
  // common/mail_factor.ts: the shared window of emailed-factor failures
  static readonly MAIL_FAILURE_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
  // common/mail.ts
  static readonly AMBIGUITY_CLAIM_MS = 24 * 60 * 60 * 1000;
  // common/mail.ts
  static readonly PROBE_AGAIN_MS = 60 * 1000;
  // common/mail.ts
  static readonly REBUILD_AFTER_MS = 60 * 60 * 1000;
  // common/mail_uses.ts
  static readonly REFUSED_SECOND_FACTOR_CAP = 10000;
  // common/malware_scan.ts
  static readonly CHUNK_BYTES = 65536;
  // common/malware_scan.ts
  static readonly MS_PER_MEBIBYTE = 1000;
  // common/malware_scan.ts
  static readonly DEFAULT_PORT = 1344;
  // common/malware_scan.ts
  static readonly DEFAULT_TLS_PORT = 11344;
  // common/malware_scan.ts
  static readonly MAX_ANSWER_BYTES = 1048576;
  // common/memory_protection.ts
  static readonly HEAP_MIN = 64;
  // common/memory_protection.ts
  static readonly DEFAULT_BYTES = 64 * 1024 * 1024;
  // common/memory_protection.ts
  static readonly MAX_BYTES = 1024 * 1024 * 1024;
  // common/memory_protection.ts
  static readonly NEARLY_FULL = 0.8;
  // common/oath_tokens.ts
  static readonly ASSIGN_TTL_MS = 24 * 60 * 60 * 1000;
  // common/oidc_rp.ts
  static readonly SURFACE_KEY_DAYS = 365;
  // common/oidc_rp.ts
  static readonly KEY_RENEW_BEFORE_MS = 30 * 24 * 3600 * 1000;
  // common/oidc_rp.ts
  static readonly ASSERTION_LIFETIME_S = 60;
  // common/oidc_rp.ts
  static readonly REQUEST_OBJECT_LIFETIME_S = 300;
  // common/oidc_rp.ts
  static readonly MAX_FLOWS = 200;
  // common/oidc_rp.ts
  static readonly FLOW_TTL_MS = 10 * 60 * 1000;
  // common/oidc_rp.ts
  static readonly BACK_CHANNEL_TIMEOUT_MS = 10 * 1000;
  // common/oidc_rp.ts
  static readonly MAX_REDIRECT_URIS = 20;
  // common/oidc_rp.ts
  static readonly RENEW_BEFORE_EXPIRY_S = 60;
  // common/oidc_rp.ts
  static readonly RENEWAL_POLL_MS = 50;
  // common/openpgp_keys.ts
  static readonly PUBLISHED_MAX = 5000;
  // common/openpgp_keys.ts
  static readonly CHALLENGES_MAX = 5000;
  // common/outbound_limits.ts
  static readonly IDLE_SOCKET_MS = 30000;
  // common/outbound_limits.ts
  static readonly MAX_REQUEST_TARGET_BYTES = 8192;
  // common/outbound_limits.ts
  static readonly MAX_HEADER_BYTES = 65536;
  // common/outbound_tls_profiles.ts
  static readonly MAX_RULES = 1024;
  // common/outbound_tls_profiles.ts
  static readonly MAX_ALPN = 8;
  // common/outbound_tls_profiles.ts
  static readonly MATERIAL_TTL_MS = 60000;
  // common/passkey_clients.ts
  static readonly MAX_ENTRIES = 500;
  // common/passkey_clients.ts
  static readonly MAX_FAILURES = 50;
  // common/passkey_evidence.ts
  static readonly MAX_RESPONSE = 1024 * 1024;
  // common/passkey_policy.ts
  static readonly MAX_CLIENT_RULES = 20;
  // common/passkey_report.ts
  static readonly RECOUNT_SLICE = 5000;
  // common/passkey_report.ts
  static readonly LIST_SCAN = 20000;
  // common/passkey_report.ts
  static readonly POPULATION_LIMIT = 50000;
  // common/passkey_report.ts
  static readonly EXPORT_LIMIT = 100000;
  // common/passkey_report.ts
  static readonly MAX_MODELS = 1000;
  // common/passkey_report.ts
  static readonly HISTORY_PROFILES = 25;
  // common/passkey_report.ts
  static readonly HISTORY_DAYS_DEFAULT = 400;
  // common/password_policy.ts
  static readonly MIN_CONTEXT_WORD = 4;
  // common/password_policy.ts
  static readonly MISSING_SAID_MAX = 1000;
  // common/password_policy.ts
  static readonly MAX_DRAWS = 1000;
  // common/person_assertions.js
  static readonly LISTING_INTERVAL_MS = 5 * 60 * 1000;
  // common/person_assertions.js
  static readonly LISTING_SLICE = 50;
  // common/person_assertions.js
  static readonly LISTING_SLICES_PER_RUN = 20;
  // common/hardware_tokens.ts: the passkeys with no device serial one
  // person's reports may block in a year.
  static readonly SERIALLESS_BLOCKS = 20;
  static readonly SERIALLESS_BLOCKS_WINDOW_MS = 365 * 24 * 60 * 60 * 1000;
  // common/piv_attestation.ts
  static readonly MAX_CERTS = 8;
  // common/piv_enrolment.ts
  static readonly MAX_PEM = 32768;
  // common/pki.js
  static readonly CLUSTER_BUILD_CLAIM_MS = 120000;
  // common/pki.js
  static readonly CLUSTER_BUILD_WAIT_MS = 180000;
  // common/pki.js
  static readonly CLUSTER_BUILD_POLL_MS = 250;
  // common/pki.js
  static readonly CLUSTER_BUILD_POLL_MAX_MS = 2000;
  // common/pki.js
  static readonly LISTENER_CERT_LIST_MAX = 102400;
  // common/pki.js
  static readonly LISTENER_CLASSICAL_CHAIN_BUDGET = 16384;
  // common/pki.js
  static readonly PROCESS_LISTENER_ALT_SIGNATURES = 2;
  // common/pki.js
  static readonly PATH_MAX_POLICY_NODES = 10000;
  // common/pki.js
  static readonly PATH_MAX_LENGTH = 12;
  // common/pki.js
  static readonly PATH_MAX_SIGNATURES = 256;
  // common/pki.js
  static readonly PATH_MAX_NAME_CHECKS = 1 << 20;
  // common/pki.js
  static readonly CERTIFY_ISSUER_MOVED_RETRIES = 3;
  // common/pki.js
  static readonly MAX_VERIFIER_CERTIFICATES = 16;
  // common/pki.js
  static readonly VERIFIER_RENEW_BEFORE_MS = 86400000;
  // common/pki.js
  static readonly MAX_OBJECTS = 200;
  // common/pki.js
  static readonly CA_RENEW_DAY_MS = 86400000;
  // common/pki.js
  static readonly CA_RENEW_KEPT = 4;
  // common/pki.js: how long a destroyed HSM CA key stays in the register
  // (and on the PKI page's record) after its destruction (#2354)
  static readonly HSM_CA_KEY_DESTROYED_KEPT_DAYS = 30;
  // common/pki.js
  static readonly PINNED_RSA_MIN_BITS = 2048;
  // common/pki.js
  static readonly SSH_HOST_CERT = 2;
  // common/pki.js
  static readonly SSH_USER_CA_LIFETIME_MAX_S = 3600;
  // common/pki.js
  static readonly KRL_SECTION_FINGERPRINT_SHA256 = 5;
  // common/pki.js
  static readonly KRL_SECTION_CERT_SERIAL_LIST = 0x20;
  // common/pki_merge.js
  static readonly PUBLISHED_PER_SLOT = 8;
  // common/pki_revocation.js
  static readonly CRL_BUILD_SLICE = 500;
  // common/policy_selection.ts
  static readonly MAX_PRECEDENCE = 1000;
  // common/policy_selection.ts
  static readonly DEFAULT_PRECEDENCE = 100;
  // common/post_login_activities.ts
  static readonly MAX_GROUPS = 50;
  // common/post_login_activities.ts
  static readonly GROUPS_QUERY_MAX = 4096;
  // common/post_login_activities.ts
  static readonly CHOOSER_HITS = 20;
  // common/pq_jose.js
  static readonly SLH_PUB_BYTES = 32;
  // common/process_memory.ts
  static readonly HEADROOM_SHARE = 0.15;
  // common/process_memory.ts
  static readonly MIN_MB = 192;
  // common/process_memory.ts
  static readonly ECS_TIMEOUT_MS = 3000;
  // common/process_memory.ts
  static readonly YOUNG_MB = 48;
  // common/process_memory.ts
  static readonly REPORT_EVERY_MS = 5 * 60 * 1000;
  // common/profile_photo.ts
  static readonly RID_BITS = 128;
  // common/profile_photo.ts
  static readonly REFETCH_MS = 7 * 24 * 60 * 60 * 1000;
  // common/profile_photo.ts
  static readonly FETCH_TIMEOUT_MS = 10000;
  // common/profile_photo.ts
  static readonly SMALLEST_COPY = 16;
  // common/proxy_protocol.ts
  static readonly PREFIX_LENGTH = 16;
  // common/proxy_protocol.ts
  static readonly MAX_BLOCK_LENGTH = 4096;
  // common/proxy_protocol.ts
  static readonly PP2_TYPE_AUTHORITY = 0x02;
  // common/proxy_protocol.ts
  static readonly PP2_TYPE_CRC32C = 0x03;
  // common/proxy_protocol.ts
  static readonly PP2_TYPE_AWS = 0xEA;
  // common/proxy_protocol.ts
  static readonly FIRST_FLIGHT_CAP = 256 * 1024;
  // common/proxy_protocol.ts
  static readonly AUDIT_WINDOW_MS = 60 * 1000;
  // common/proxy_protocol.ts
  static readonly AUDIT_MAX_KEYS = 1024;
  // common/pskc.ts
  static readonly MAX_PACKAGES = 2000;
  // common/realms.js
  static readonly ABSENT_MS = 60 * 1000;
  // common/realms.js and persistence/persistence_minted.js: how long a row
  // that could not be read is not asked for again (#3219).
  static readonly UNREAD_MS = 5 * 1000;
  // persistence/persistence_minted.js: how many of them are remembered as
  // logged.
  static readonly UNREAD_LOGGED_MAX = 10000;
  // common/realms.js
  static readonly RETIRING_GRACE_MS = 30000;
  // common/realms.js
  static readonly PAGE_FROM_ROWS = 500;

  /** The most rows a full agent register drops at one write (#3028). */
  static readonly AGENT_STORE_BATCH = 100;
  // common/agent_bound_hosts.ts: how long a deleted host stays among the
  // hosts an agent was issued on, for a hold placed as it was deleted.
  static readonly AGENT_BOUND_GONE_GRACE_MS = 60 * 60 * 1000;
  // common/agent_approvals.ts: how many states of one waiting call are good.
  static readonly AGENT_CALL_TICKETS = 8;
  // common/request_headers.ts and others
  static readonly MAX_NAME_SAID = 128;
  // common/request_phases.js and others
  static readonly WINDOW_MS = 60 * 1000;
  // common/request_phases.js
  static readonly SAMPLES_PER_ROUTE = 4000;
  // common/request_phases.js
  static readonly MAX_ROUTES = 64;
  // common/request_phases.js
  static readonly REPORTED_ROUTES = 12;
  // common/request_pool.js
  static readonly CLIENT_KEYS_MAX = 20000;
  // common/request_pool.js
  static readonly CLIENT_KEYS_PRUNED_PER_DISPATCH = 4;
  // common/request_pool.js
  static readonly CODE_BODY_MAX = 16 * 1024;
  // common/request_pool.js
  static readonly REFRESH_LEARN_MAX = 64 * 1024;
  // common/request_pool.js
  static readonly REFRESH_TOKEN_MAX = 12 * 1024;
  // common/request_pool.js
  static readonly REAP_AFTER_MS = 30000;
  // common/request_pool.js
  static readonly REAP_DESCRIBED = 5;
  // common/request_pool.js
  static readonly WARN_WINDOW_MS = 1000;
  // common/request_pool.js
  static readonly QUICK_EXIT_MS = 5000;
  // common/request_pool.js
  static readonly QUICK_EXIT_LIMIT = 3;
  // common/request_pool.js
  static readonly AFFINITY_MAX = 5000;
  // common/request_pool.js
  static readonly GIVE_UP_RETRY_CAP_MS = 60 * 60 * 1000;
  // common/request_pool.js
  static readonly GIVE_UP_RETRY_DEFAULT_MS = 300000;
  // common/request_pool.js
  static readonly RECENT_WEIGHT = 0.1;
  // common/request_pool.js
  static readonly LISTENER_BRANCH_GRACE_MS = 30000;
  // common/request_pool.js: how long the answer of a request that replaced
  // the service Root is held for this process's listener to chain to it
  // (#3102), and the pause between two looks. Shorter than the grace
  // above, so a branch that never arrives costs the answer this and no more.
  static readonly LISTENER_HOLD_MS = 20000;
  // common/request_pool.js
  static readonly LISTENER_HOLD_RETRY_MS = 100;
  // common/request_pool.js
  static readonly EXITS_KEPT = 20;
  // common/request_pool.js
  static readonly MIN_START_BYTES = 128 * 1024 * 1024;
  // common/request_pool.js
  static readonly START_WIDTH_MAX = 64;
  // common/request_pool.js
  static readonly KEY_LOG_LIMIT = 4096;
  // common/request_pool.js
  static readonly OPERATION_KEYS_LIMIT = 512;
  // common/request_pool.js
  static readonly BARRIER_ROUND_MS = 5000;
  // common/request_pool.js
  static readonly BARRIER_ROUND_SPACING_MS = 250;
  // common/request_pool.js
  static readonly READ_BARRIER_TIMEOUT_DEFAULT_MS = 30000;
  // common/request_pool.js
  static readonly PROMPT_HEADERS_BYTES = 5 * 1024 * 1024;
  // common/request_pool.js
  static readonly REPLAY_BODY_BYTES = 1024 * 1024;
  // common/request_pool.js
  static readonly WORKER_ANSWER_MAX_HEADER_BYTES = 1024 * 1024;
  // common/request_worker.ts, common/cell_channel.ts
  static readonly WORKER_REQUEST_MAX_HEADER_BYTES = 1024 * 1024;
  // common/request_pool.js
  static readonly LOOP_LAG_FRESH_MS = 30 * 1000;
  // common/request_pool.js
  static readonly RETIRE_DRAIN_MS = 8000;
  // common/request_worker.ts
  static readonly START_GIVE_UP_FACTOR = 4;
  // common/request_worker.ts
  static readonly RELEASE_WAIT_MS = 2000;
  // common/request_worker.ts: how long a new key generation waits for the
  // front process's decision before it is refused (#1392's review)
  static readonly KEY_PROPOSAL_WAIT_MS = 30 * 1000;
  // common/helpers.js: how many times a key generation that lost to one
  // another process offered first is built again on the adopted set and
  // offered again (#1392's review)
  static readonly KEY_GENERATION_RETRIES = 2;
  // common/response_models.ts
  static readonly RETRY_MS = 60 * 1000;
  // common/response_models.ts
  static readonly MAX_LOGGED = 2000;
  // common/revocation_status.js
  static readonly PARSE_MEMO_ENTRIES = 8192;
  // common/revocation_status.js
  static readonly PRESENTED_CHAIN_ENTRIES = 1024;
  // common/revocation_status.js
  static readonly PRESENTED_CHAIN_FLOOR_MS = 3600 * 1000;
  // common/revocation_status.js: the rows of `tls.verifiedTickets` a
  // process holds per realm before the one that expires soonest is
  // forgotten to make room (#3105); forgetting one only demotes a
  // resumption of it. About 364 client-certificate full handshakes a second
  // across a cell at the default lifetime (*Sizing* there)
  static readonly VERIFIED_TICKET_ENTRIES = 262144;
  // common/revocation_status.js: the looks for a row to forget per insert,
  // so a store outage (every row journalled) costs bounded work
  static readonly VERIFIED_TICKET_EVICT_TRIES = 32;
  // common/revocation_status.js: the pause between two read barriers for a
  // TLS 1.2 ticket's row (#3105), as `tls_server.js`'s ticket names
  static readonly VERIFIED_TICKET_BARRIER_PAUSE_MS = 250;
  // common/revocation_status.js
  static readonly ALL_REASONS = 0x1FE;
  // common/revocation_status.js
  static readonly REASON_CERTIFICATE_HOLD = 6;
  // common/revocation_status.js
  static readonly REASON_REMOVE_FROM_CRL = 8;
  // common/revocation_status.js
  static readonly KEY_USAGE_CRL_SIGN = 6;
  // common/revocation_status.js
  static readonly REFUSED_HOSTS_HELD = 256;
  // common/revocation_status.js
  static readonly WARNED_NOT_DIALLED_MAX = 256;
  // common/revocation_status.js
  static readonly CRL_SIGNER_DEPTH = 3;
  // common/script_integrity.ts
  static readonly NONCE_BITS = 128;
  // common/secret_destinations.ts
  static readonly MAX_CA_TEXT = 65536;
  // common/secrets.js
  static readonly AZURE_RSA_MIN_BITS = 3072;
  // common/seq_allocator.ts
  static readonly FOREVER_MS = 1000 * 365 * 24 * 60 * 60 * 1000;
  // common/service_account_rotation.ts and others
  static readonly HOUR_MS = 60 * 60 * 1000;
  // common/service_account_rotation.ts
  static readonly CLAIM_TTL_MS = 5 * 60 * 1000;
  // common/service_accounts.ts
  static readonly MAX_SECRET_NAME = 512;
  // common/signer_truststore.ts and others
  static readonly MAX_ANCHORS = 32;
  // common/signer_truststore.ts and others
  static readonly MAX_INTERMEDIATES = 64;
  // common/signing_rotation.ts
  static readonly CHECK_EVERY_MS = 3600000;
  // common/signing_rotation.ts
  static readonly SKEW_MS = 300000;
  // common/ssh_issued.ts
  static readonly ENTRY_GRACE_MS = 24 * 60 * 60 * 1000;
  // common/ssh_user_ca.ts
  static readonly SOFTWARE_LIFETIME_S = 300;
  // common/ssh_user_ca.ts
  static readonly HARDWARE_LIFETIME_S = 3600;
  // common/ssh_user_ca.ts
  static readonly DEFAULT_PERSON_MAX = 20;
  // common/ssh_user_ca.ts
  static readonly KRL_EVERY_MS = 5 * 60 * 1000;
  // common/ssh_user_ca.ts
  static readonly MAX_CHALLENGE = 1024;
  // common/staging_directory.ts
  static readonly RESERVE_BYTES = 16 * 1024 * 1024;
  // common/step_address.ts
  static readonly STEP_COOKIE_S = 600;
  // common/thread_activity.ts
  static readonly SEGMENT_MAX = 24;
  // common/thread_activity.ts
  static readonly PATH_MAX = 160;
  // common/thread_activity.ts: the kinds of synchronous store question a
  // window counts apart; past it they are counted as one
  static readonly THREAD_SYNC_KINDS_MAX = 64;
  // common/tls_client_certificates.js
  static readonly PKCS12_PASSWORD_MIN = 8;
  // common/tls_client_certificates.js
  static readonly BACKFILL_SLICE = 200;
  // common/tls_client_certificates.js
  static readonly OWED_INTERVAL_MS = 5 * 60 * 1000;
  // common/tls_client_certificates.js
  static readonly OWED_SLICE = 50;
  // common/tls_client_certificates.js
  static readonly OWED_SLICES_PER_RUN = 20;
  // common/tls_client_certificates.js
  static readonly MEMO_ENTRIES = 256;
  // common/transactions.ts
  static readonly ID_BYTES = 32;
  // common/transactions.ts
  static readonly REDEMPTION_BYTES = 16;
  // common/transactions.ts
  static readonly REDRAWS = 3;
  // common/transactions.ts
  static readonly CONCURRENT_MS = 2000;
  // common/transactions.ts
  static readonly EXPIRE_MS = 60 * 1000;
  // common/transactions.ts
  static readonly PURGE_BODY_MS = 10 * 60 * 1000;
  // common/transactions.ts
  static readonly PURGE_TOMBSTONE_MS = 24 * 60 * 60 * 1000;
  // common/transactions.ts
  static readonly RETIRE_PENDING_MS = 5 * 60 * 1000;
  // common/transactions.ts
  static readonly UNAVAILABLE_WINDOW_MS = 60 * 1000;
  // common/truststores.ts
  static readonly MAX_STORES = 64;
  // common/truststores.ts
  static readonly MAX_SSH_KEYS = 32;
  // common/truststores.ts
  static readonly MAX_COSIGN_KEYS = 32;
  // common/used_assertions.js
  static readonly DEFAULT_CAP = 1000;
  // common/used_assertions.js
  static readonly PURGE_INTERVAL_MS = 60 * 1000;
  // common/used_assertions.js
  static readonly MAX_SHOWN = 512;
  // common/used_assertions.js
  static readonly SEARCH_WINDOW = 5000;
  // common/validation.js
  static readonly JSON_MAX_DEPTH = 12;
  // common/validation.js
  static readonly JSON_MAX_KEYS = 4096;
  // common/websecurity.ts
  static readonly FAILURE_DELAY_BASE_MS = 250;
  // common/websecurity.ts
  static readonly FAILURE_DELAY_CAP_MS = 4000;
  // common/registration_lock.ts: one registration act on one person
  static readonly REGISTRATION_LOCK_TTL_MS = 30 * 1000;
  // common/pki_revocation.js: one start's look at misplaced revocations
  static readonly ROOT_ADOPTION_TTL_MS = 2 * 60 * 1000;
  // common/pki_revocation.js: the claim must have this long left at the write
  static readonly ROOT_ADOPTION_SAFETY_MS = 30 * 1000;
  // common/registration_jobs.ts: the expiry job's fixed interval
  static readonly REGISTRATION_EXPIRE_EVERY_MS = 5 * 60 * 1000;
  // authn/registration_signups.ts: how long one step-2 submit holds a
  // sign-up link against a second (#1395, email-first); a submit that dies
  // without giving it back frees it after this
  static readonly REGISTRATION_SIGNUP_ATTEMPT_MS = 60 * 1000;
  // authn/registration_signups.ts: how many failed step-2 submits a sign-up
  // link survives; the link is gone at this many
  static readonly REGISTRATION_SIGNUP_ATTEMPTS = 5;
  // authn/registration_signups.ts: how long a spent link's mark outlives
  // the link's own expiry, so a copy replicated late is still refused
  static readonly REGISTRATION_SIGNUP_SPENT_SLACK_MS = 60 * 1000;
  // authn/registration_signups.ts: how many live sign-up links one address
  // holds at once; the oldest goes only once a newer one has been queued
  static readonly REGISTRATION_SIGNUP_LINKS_PER_ADDRESS = 3;
  // authn/registration_signups.ts: the rolling window the sign-up limits
  // count step-1 attempts in (rcbj on PR #2754: one hour, rolling)
  static readonly REGISTRATION_SIGNUP_WINDOW_MS = 60 * 60 * 1000;
  // authn/registration_signups.ts: how many limits' search hints one
  // process keeps per realm; past it the oldest goes (a longer search)
  static readonly REGISTRATION_SIGNUP_WINDOW_HINTS = 1024;
  // common/redirect_notice.ts: how many destination origins one sign-on
  // session keeps as "do not ask again" (#2982); past it the oldest goes
  static readonly LEAVING_REMEMBER_CAP = 32;
  // common/redirect_notice.ts: how long a held hop's Continue ticket
  // verifies (#2982)
  static readonly LEAVING_TICKET_TTL_S = 300;
  // common/websecurity.ts
  static readonly FAILURE_QUIET_MS = 900000;
  // common/websecurity.ts
  static readonly MAX_BUCKETS = 20000;
  // common/websecurity.ts: how many buckets one process counts in the
  // shared window at once from attemptAndShare() (#2935); past it a miss
  // is counted here only, so a flood cannot queue the store's few
  // connections in front of every other door's count
  static readonly SHARED_COUNTS_IN_FLIGHT = 16;
  // common/cell_people.ts: how many people one question asks a cell about,
  // how many one request asks for, how often it looks again for whom an
  // answer led to, how deep a body is read for names, and how long a name is
  static readonly CELL_PEOPLE_BATCH = 250;
  static readonly CELL_PEOPLE_MAX = 1000;
  static readonly CELL_PEOPLE_ROUNDS = 3;
  static readonly CELL_PEOPLE_DEPTH = 8;
  static readonly CELL_PEOPLE_NAME = 1024;
  // common/cell_approvals.ts: how long the list of what waits for a person
  // waits for the other cells, how many requests and how many standing
  // approvals one of them may answer with, how much of a clock's difference
  // between two cells is none, and how long a tag that stands for a cell is
  static readonly CELL_APPROVALS_ANSWER_MS = 3000;
  static readonly CELL_APPROVALS_ROWS = 100;
  static readonly CELL_APPROVALS_STANDING = 50;
  static readonly CELL_APPROVALS_SKEW_S = 60;
  static readonly CELL_APPROVALS_TAG = 22;
  // common/xml_rsa_grandfathered.js
  static readonly CLAIM_MS = 10 * 60 * 1000;
  // common/xml_rsa_grandfathered.js
  static readonly SCAN_BUDGET_MS = 2 * 60 * 1000;
  // common/xml_rsa_grandfathered.js
  static readonly SCAN_PAGE = 500;
  // common/yubiotp_store.ts
  static readonly NONCE_MS = 5 * 60 * 1000;
  // common/yubiotp_store.ts and others
  static readonly MAX_PAGE = 500;
  // common/yubiotp_store.ts and others
  static readonly NEWEST_CAP = 1000;
  // common/yubiotp_store.ts
  static readonly NONCE_CAP = 10000;
  // common/dns_over_https.ts: the longest DNS message there is
  static readonly DNS_MESSAGE_MAX = 65535;
  // common/public_suffix.ts: fetched again after a day, unusable after 30
  static readonly PUBLIC_SUFFIX_FRESH_MS = 24 * 60 * 60 * 1000;
  static readonly PUBLIC_SUFFIX_OLDEST_MS = 30 * 24 * 60 * 60 * 1000;
  static readonly PUBLIC_SUFFIX_RETRY_MS = 5 * 60 * 1000;
  static readonly PUBLIC_SUFFIX_BYTES = 4 * 1024 * 1024;
  // common/applications.js: the applications and values one process names
  static readonly MAX_SUBJECT_TYPE_WARNINGS = 1000;
}
export = CommonProperties;
