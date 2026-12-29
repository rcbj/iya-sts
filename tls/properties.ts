// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of tls/. One leaf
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

class TlsProperties {
  // tls/alert_close.ts
  static readonly CLOSE_DELAY_MS = 2000;
  // tls/alert_close.ts
  static readonly MAX_HELD = 256;
  // tls/alert_close.ts
  static readonly LOG_EVERY_MS = 60000;
  // tls/certificate_handoff.ts
  static readonly HANDOFF_S = 300;
  // tls/certificate_handoff.ts
  static readonly CONTINUATION_S = 60;
  // tls/client_hello.ts
  static readonly MAX_HELLO_BYTES = 64 * 1024;
  // tls/client_hello.ts
  static readonly HELLO_WAIT_MS = 10 * 1000;
  // tls/client_hello.ts
  static readonly MAX_PENDING = 20000;
  // tls/client_hello.ts
  static readonly RECORD_HANDSHAKE = 0x16;
  // tls/client_hello.ts
  static readonly RECORD_HEADER_BYTES = 5;
  // tls/client_hello.ts
  static readonly EXT_ALPN = 0x0010;
  // tls/client_hello.ts
  static readonly EXT_PRE_SHARED_KEY = 0x0029;
  // tls/client_hello.ts
  static readonly EXT_EARLY_DATA = 0x002a;
  // tls/client_hello.ts
  static readonly EXT_SIGNATURE_ALGORITHMS = 0x000d;
  // tls/client_hello.ts
  static readonly EXT_SUPPORTED_VERSIONS = 0x002b;
  // tls/key_exchange.ts
  static readonly MAX_GROUPS = 32;
  // tls/key_exchange.ts
  static readonly MAX_LISTENERS = 64;
  // tls/key_exchange.ts
  static readonly KEX_GROUP_TAG = 0xb3;
  // tls/ocsp_stapling.ts
  static readonly HANDSHAKE_WAIT_MS = 3000;
  // tls/ocsp_stapling.ts
  static readonly RETRY_MS = 60 * 1000;
  // tls/ocsp_stapling.ts
  static readonly IDLE_MS = 24 * 3600 * 1000;
  // tls/ocsp_stapling.ts
  static readonly MAX_STAPLES = 64;
  // tls/ocsp_stapling.ts
  static readonly MIN_EVERY_MS = 30 * 1000;
  // tls/ocsp_stapling.ts
  static readonly MAX_EVERY_MS = 15 * 60 * 1000;
  // tls/session_tickets.ts
  static readonly KEY_BYTES = 48;
  // tls/tls_server.js
  static readonly MAX_ANCHORS = 32;
  // tls/tls_server.js
  static readonly LISTENER_RENEW_EVERY_MS = 3600 * 1000;
  // tls/tls_server.js
  static readonly SESSION_HELLO_LIMIT = 64 * 1024;
  // tls/tls_server.js
  static readonly SESSION_HELLO_WAIT_MS = 10 * 1000;
  // tls/tls_server.js
  static readonly TICKET_NAME_ENTRIES = 4096;
  // tls/tls_server.js
  static readonly TICKET_NAME_SHARED_ENTRIES = 4096;
  // tls/tls_server.js
  static readonly TICKET_NAME_BARRIERS = 4;
  // tls/tls_server.js
  static readonly TICKET_NAME_BARRIER_PAUSE_MS = 250;
  // tls/tls_server.js: how long a verified TLS 1.3 ticket on a listener
  // sharing the cluster's key waits for its row to be committed before it
  // is sent anyway (#3105). Node sends nothing on the connection meanwhile,
  // so this bounds the delay a slow store adds to the first response.
  static readonly TICKET_RELEASE_WAIT_MS = 2000;
  // tls/tls_server.js: the range `http.maxHeaderBytes` is held to (#3235),
  // and node's own `http.maxHeaderSize` when no NODE_OPTIONS or command line
  // changed it.
  static readonly LEAST_HEADER_BYTES = 8192;
  static readonly MOST_HEADER_BYTES = 65536;
  static readonly NODE_HEADER_BYTES = 16384;
}
export = TlsProperties;
