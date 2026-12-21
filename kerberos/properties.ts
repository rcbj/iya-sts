// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of kerberos/. One leaf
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

class KerberosProperties {
  // kerberos/krb5_asn1.js
  static readonly MAX_INPUT_BYTES = 2 * 1024 * 1024;
  // kerberos/krb5_asn1.js
  static readonly MAX_DEPTH = 32;
  // kerberos/krb5_delegation.ts
  static readonly S4U_X509_USER_CKSUM = 26;
  // kerberos/krb5_delegation.ts
  static readonly S4U_X509_USER_REPLY_CKSUM = 27;
  // kerberos/krb5_delegation.ts
  static readonly OPTION_USE_REPLY_KEY_USAGE = 2;
  // kerberos/krb5_fast.ts
  static readonly COOKIE_LIFETIME_MS = 10 * 60 * 1000;
  // kerberos/krb5_fast_codec.ts
  static readonly UTF8_STRING = 0x0c;
  // kerberos/krb5_gss.js
  static readonly CHECKSUM_TYPE_GSS = 0x8003;
  // kerberos/krb5_home.ts
  static readonly SVC_UNAVAILABLE = 29;
  // kerberos/krb5_home.ts
  static readonly POLICY = 12;
  // kerberos/krb5_kdc.js
  static readonly PAC_CLAIMS_MAX_BYTES = 65536;
  // kerberos/krb5_kdc.js
  static readonly PA_OTP_REQUEST = 142;
  // kerberos/krb5_kdc.js
  static readonly PA_REQ_ENC_PA_REP = 149;
  // kerberos/krb5_kdc.js
  static readonly KEY_USAGE_AS_REQ = 56;
  // kerberos/krb5_kdc.js
  static readonly AD_FX_FAST_ARMOR = 71;
  // kerberos/krb5_kdc.js
  static readonly AD_FX_FAST_USED = 72;
  // kerberos/krb5_keytab_backfill.js and others
  static readonly EVERY_MS = 5 * 60 * 1000;
  // kerberos/krb5_keytab_backfill.js
  static readonly SLICE = 100;
  // kerberos/krb5_krbtgt_rotation.ts
  static readonly CHECK_EVERY_MS = 3600000;
  // kerberos/krb5_messages.js
  static readonly PVNO = 5;
  // kerberos/krb5_ndr.js
  static readonly MAX_NDR_BYTES = 1024 * 1024;
  // kerberos/krb5_ndr.js
  static readonly MAX_ARRAY_ELEMENTS = 8192;
  // kerberos/krb5_ndr.js
  static readonly FILETIME_EPOCH_DIFFERENCE_MS = 11644473600000;
  // kerberos/krb5_ndr.js
  static readonly TYPE_MARSHALLING_HEADER_BYTES = 16;
  // kerberos/krb5_pac.js
  static readonly KERB_NON_KERB_CKSUM_SALT = 17;
  // kerberos/krb5_pac.js
  static readonly USER_FLAG_EXTRA_SIDS = 0x00000020;
  // kerberos/krb5_pac.js
  static readonly USER_FLAG_RESOURCE_GROUPS = 0x00000200;
  // kerberos/krb5_pac.js
  static readonly UPN_DNS_FLAG_EXTENDED = 0x00000002;
  // kerberos/krb5_pac.js
  static readonly MAX_BUFFERS = 64;
  // kerberos/krb5_pac.js
  static readonly CLAIMS_MAX_SIZE = 10 * 1024 * 1024;
  // kerberos/krb5_pkinit.ts
  static readonly KEY_USAGE_FRESHNESS = 514;
  // kerberos/krb5_pkinit.ts
  static readonly KDC_RENEW_MARGIN_MS = 24 * 60 * 60 * 1000;
  // kerberos/krb5_pkinit_codec.ts
  static readonly OID_TAG = 0x06;
  // kerberos/krb5_pkinit_codec.ts
  static readonly BIT_STRING_TAG = 0x03;
  // kerberos/krb5_principals.js
  static readonly MAX_KEYED_PRINCIPALS = 4096;
  // kerberos/krb5_principals.js
  static readonly AUTO_RID_BASE = 5000;
  // kerberos/krb5_principals.js
  static readonly AUTO_RID_LIMIT = 0x40000000;
  // kerberos/krb5_s2k_grace.js
  static readonly CLAIM_MS = 10 * 60 * 1000;
  // kerberos/krb5_service.js
  static readonly CLAIM_SKEW_MS = 60 * 1000;
  // kerberos/krb5_tokens.ts
  static readonly KRB_CRED_ENCPART = 14;
  // kerberos/krb5_trusts.ts
  static readonly TRUST_TYPE_UPLEVEL = 2;
  // kerberos/krb5_trusts.ts
  static readonly TRUST_TYPE_MIT = 3;
  // kerberos/krb5_trusts.ts
  static readonly MIN_PASSWORD_LENGTH = 16;
  // kerberos/krb5_trusts.ts
  static readonly MAX_RECORDS = 256;
  // kerberos/krb5_principals.js: RFC 6806 section 5's NT-ENTERPRISE
  static readonly NT_ENTERPRISE = 10;
}
export = KerberosProperties;
