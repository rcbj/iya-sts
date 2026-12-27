// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of ldap/. One leaf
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

class LdapProperties {
  // ldap/directory_window.ts
  static readonly PAGE = 500;
  // ldap/directory_window.ts
  static readonly PAGES_AT_ONCE = 4;
  // ldap/ldap_cluster_connections.ts
  static readonly PUBLISH_DELAY_MS = 250;
  // ldap/ldap_cluster_connections.ts
  static readonly MAINTAIN_EVERY_MS = 15 * 1000;
  // ldap/ldap_cluster_connections.ts
  static readonly INSTRUCTION_TTL_MS = 2 * 60 * 1000;
  // ldap/ldap_matching.ts
  static readonly MAX_SUBSTRING_COMPONENTS = 32;
  // ldap/ldap_server.js
  static readonly NARROWED_SEARCH_CAP = 1000;
  // ldap/ldap_server.js
  static readonly MAX_NARROWING_LOOKUPS = 16;
  // ldap/ldap_server.js
  static readonly HOLDER_SCAN_SLICE = 2000;
  // ldap/ldap_server.js
  static readonly PASSKEY_SCAN_PAGE = 500;
  // ldap/ldap_server.js
  static readonly POLICY_HOLDER_READ = 10000;
  // ldap/ldap_server.js
  static readonly USER_NAME_ANSWERS_MAX = 64;
  // ldap/ldap_server.js
  static readonly MAX_SUBTREE_LISTINGS = 64;
  // ldap/ldap_server.js: writes a container's listing is brought up to date
  // by, past which it is walked again.
  static readonly MAX_LISTING_CHANGES = 10000;
  // ldap/ldap_server.js
  static readonly DELEGATION_MARKS_MAX = 10000;
  // ldap/ldap_server.js
  static readonly HELD_NAMES_TOUCH_LIMIT = 4096;
  // ldap/ldap_server.js
  static readonly CREATE_RACE_WINDOW_S = 60;
  // ldap/ldap_server.js
  static readonly UUID_BATCH = 500;
  // ldap/ldap_server.js
  static readonly STORE_BATCHES_AT_ONCE = 4;
  // ldap/ldap_server.js
  static readonly BY_NAME_AT_ONCE = 8;
  // ldap/ldap_server.js
  static readonly DEVICE_OWNER_LIMIT = 1000;
  // ldap/ldap_server.js
  static readonly CREDENTIAL_TALLIES_KEPT_MS = 10000;
  // ldap/ldap_server.js
  static readonly ERROR_CLOSE_MS = 2000;
  // ldap/ldap_server.js
  static readonly DIRECTORY_SEARCH_SCAN = 5000;
  // ldap/ldap_server.js
  static readonly DIRECTORY_SEARCH_PAGE = 500;
  // ldap/ldap_server.js
  static readonly WINDOWED_PAGE_CAP = 100000;
  // ldap/ldap_server.js
  static readonly DELEGATE_CANDIDATE_CAP = 10;
  // ldap/ldap_server.js
  static readonly DELEGATE_CANDIDATE_OVERFETCH = 5;
  // ldap/ldap_server.js
  static readonly DELEGATE_CANDIDATE_MIN = 3;
  // ldap/ldap_server.js
  static readonly PERSON_BATCH_CHUNK = 500;
  // ldap/ldap_server.js
  static readonly OWNER_REFERENCE_LIMIT = 1000;
  // ldap/ldap_server.js
  static readonly MAX_GROUP_OWNERS = 25;
  // ldap/ldap_server.js: the back-link repair's interval (#1622), a day.
  static readonly BACK_LINK_REPAIR_EVERY_MS = 86400000;
  // ldap/person_editor.ts
  static readonly MAX_VALUE_LENGTH = 1024;
  // ldap/pseudonym_rules.js
  static readonly CAP = 8;
  // ldap/pseudonym_rules.js
  static readonly MAX_LENGTH = 254;
}
export = LdapProperties;
