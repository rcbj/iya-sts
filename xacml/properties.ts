// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of xacml/. One leaf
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

class XacmlProperties {
  // xacml/fga_map.ts
  static readonly MAX_ROWS = 256;
  // xacml/fga_policies.ts
  static readonly MAX_NAME_ATTEMPTS = 50;
  // xacml/fga_policies.ts and others
  static readonly MAX_SLUG = 80;
  // xacml/pep_audit.ts
  static readonly MAX_EVENTS = 500;
  // xacml/xacml.ts
  static readonly PIP_MAX_DESIGNATORS = 50;
  // xacml/xacml_attribute_rows.ts
  static readonly MAX_DEPTH = 6;
  // xacml/xacml_attribute_rows.ts
  static readonly MAX_ID_LENGTH = 512;
  // xacml/xacml_attribute_rows.ts
  static readonly MAX_NESTING = 8;
  // xacml/xacml_attribute_rows.ts
  static readonly MAX_VALUE = 8192;
  // xacml/xacml_attribute_rows.ts
  static readonly MAX_BAG = 256;
  // xacml/xacml_functions.js
  static readonly REGEX_PATTERN_MAX = 1024;
  // xacml/xacml_functions.js
  static readonly REGEX_INPUT_MAX = 4096;
  // xacml/xacml_functions.js
  static readonly WARNED_PATTERNS_MAX = 256;
  // xacml/xacml_pep_clusters.ts
  static readonly MAX_MEMBERS = 256;
  // xacml/xacml_pep_http.ts
  static readonly NUDGE_LIFETIME_S = 60;
  // xacml/xacml_pep_http.ts
  static readonly MAX_BODY_BYTES = 16 * 1024;
  // xacml/xacml_pep_listeners.ts
  static readonly MAX_LISTENERS = 32;
  // xacml/xacml_pep_listeners.ts and others
  static readonly MAX_NAMES = 16;
  // xacml/xacml_pep_proxy.ts
  static readonly TICKET_LIFETIME_S = 120;
  // xacml/xacml_pep_proxy.ts
  static readonly MAX_TICKETS = 10000;
  // xacml/xacml_pep_route_policies.ts
  static readonly PROXY_HTTPS_PORT = 9543;
  // xacml/xacml_pep_settings.ts
  static readonly URL_MAX = 2048;
  // xacml/xacml_store.ts
  static readonly MAX_PARSED_POLICIES = 1024;
  // xacml/xacml_admin.ts: the lock of one realm's policy repository
  static readonly CHANGE_LOCK_MS = 30000;
  static readonly CHANGE_LOCK_SAFETY_MS = 5000;
  static readonly CHANGE_WAIT_MS = 5000;
  // xacml/xacml_alfa.ts
  static readonly MAX_ALFA_DEPTH = 100;
  // xacml/xacml_xml.js
  static readonly MAX_XML_DEPTH = 100;
  // xacml/xacml_store.ts
  static readonly REVISION_CLAIM_MS = 30000;
  // xacml/xacml_store.ts
  static readonly REVISION_POLL_MS = 100;
  // xacml/xacml_store.ts
  static readonly REQUEST_WAIT_MS = 3000;
  // xacml/xacml_store.ts
  static readonly HIGHEST_TIMEOUT_MS = 1000;
  // xacml/xacml_store.ts
  static readonly OUTAGE_RETRY_MS = 5000;
  // xacml/xacml_store.ts
  static readonly FLIGHT_ROUNDS = 3;
  // xacml/agent_explanations.ts: how many decisions one answer lists, and
  // the longest text.
  static readonly EXPLANATION_PAGE = 200;
  static readonly EXPLANATION_TEXT_MAX = 1024;
  // xacml/agent_explanations.ts: the most rows a full realm drops at once,
  // and the longest agents.decisionRetentionDays.
  static readonly EXPLANATIONS_DROPPED = 1000;
  static readonly EXPLANATION_DAYS_MAX = 3650;
}
export = XacmlProperties;
