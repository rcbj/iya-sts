// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of oid4vc/. One leaf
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

class Oid4vcProperties {
  // oid4vc/mdoc_authority.ts
  static readonly MINT_WAIT_MS = 15000;
  // oid4vc/mdoc_authority.ts
  static readonly MINT_POLL_MS = 100;
  // oid4vc/mdoc_authority.ts
  static readonly HOUR_MS = 3600000;
  // oid4vc/mdoc_authority.ts
  static readonly YEAR_MS = 365 * 86400000;
  // oid4vc/person_did.ts
  static readonly RID_BITS = 128;
  // oid4vc/person_did.ts
  static readonly PENDING_TTL_S = 600;
  // oid4vc/person_did.ts
  static readonly MAX_VERSIONS = 50;
  // oid4vc/person_did.ts
  static readonly MAX_RECORDS = 25;
  // oid4vc/siop.ts
  static readonly MAX_SUBJECTS = 10;
  // oid4vc/siop.ts
  static readonly SKEW_S = 60;
  // oid4vc/siop.ts
  static readonly REPORTED_NAME_MAX = 80;
  // oid4vc/vc_api.ts
  static readonly DEFAULT_STATUS_MS = 365 * 86400000;
  // oid4vc/vc_api.ts
  static readonly MAX_ISSUED = 4096;
  // oid4vc/vc_issued.ts
  static readonly MAX_PER_ROW = 64;
  // oid4vc/vc_data_integrity.ts: the proofs of one document's set.
  static readonly MAX_PROOFS = 32;
  // oid4vc/vc_issuer.ts
  static readonly VCI_NONCE_TTL_MS = 5 * 60 * 1000;
  // oid4vc/vc_mdoc.ts
  static readonly TAG_COSE_SIGN1 = 18;
  // oid4vc/vc_mdoc_issue.ts
  static readonly TAG_FULL_DATE = 1004;
  // oid4vc/vc_mdoc_issue.ts and others
  static readonly TAG_ENCODED_CBOR = 24;
  // oid4vc/vc_mdoc_issue.ts and others
  static readonly X5CHAIN = 33;
  // oid4vc/vc_offers.ts
  static readonly OFFER_TTL_MS = 10 * 60 * 1000;
  // oid4vc/vc_offers.ts and others
  static readonly CLAIM_SKEW_MS = 60 * 1000;
  /** The JWK members that are private or secret (RFC 7518, and AKP). */
  static readonly PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi',
                                         'oth', 'k', 'priv'];
  // oid4vc/vc_status.ts
  static readonly LIST_SIZE = 131072;
  static readonly STATUS_CHANGE_CLAIM_MS = 5 * 60 * 1000;
  // oid4vc/vc_issuer.ts: a day, and the time a status entry allows between
  // its allocation and the signing of its credential.
  static readonly DAY_MS = 24 * 60 * 60 * 1000;
  static readonly STATUS_SIGNING_SKEW_MS = 60 * 1000;
  // oid4vc/vc_status.ts
  static readonly TSL_BITS = 2;
  // oid4vc/vc_status.ts
  static readonly SUSPENDED = 2;
  // oid4vc/vc_status.ts
  static readonly EXPIRED_LOOKBACK_DAYS = 7;
  // oid4vc/vc_status.ts
  static readonly ALLOCATED_LOOKBACK_DAYS = 800;
  // oid4vc/vc_status.ts
  static readonly NEGATIVE_CACHE_MS = 30 * 1000;
  // oid4vc/vc_status.ts
  static readonly MAX_FETCHED = 256;
  // oid4vc/vc_status.ts
  static readonly MAX_SIGNED_TOKENS = 1024;
  // oid4vc/vc_status_codec.ts
  static readonly BITSTRING_MIN_ENTRIES = 131072;
  // oid4vc/vc_status_codec.ts
  static readonly DEFAULT_MAX_INFLATED = 32 * 1024 * 1024;
  // oid4vc/vc_status_codec.ts
  static readonly CBOR_MAX_DEPTH = 64;
  // oid4vc/vc_trusted_list.ts
  static readonly REFRESH_MARGIN_MS = 60 * 60 * 1000;
  // oid4vc/vc_verifier.ts
  static readonly VP_TTL_MS = 10 * 60 * 1000;
  // oid4vc/vc_verifier_config.ts
  static readonly MAX_REQUESTED = 40;
}
export = Oid4vcProperties;
