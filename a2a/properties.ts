// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed bounds and names of a2a/ (#3721). One leaf class of static
// fields, requiring nothing. None is a setting (those are rows of
// common/config.js) and none is an error code (common/error_codes.js).
//

class A2aProperties {
  // The most bytes of one Agent Card, as canonical JSON.
  static readonly CARD_MAX_BYTES = 65536;
  // The most members of a list or a map of a card.
  static readonly LIST_MAX = 100;
  // The most characters of one text of a card.
  static readonly TEXT_MAX = 4096;
  // How deep an extension's `params` may nest.
  static readonly DEPTH_MAX = 16;
  // The most signatures of a card that are tried.
  static readonly SIGNATURES_MAX = 10;
  // The most signed cards a process keeps.
  static readonly CACHE_MAX = 500;
  // The cards on a page of the registry, and the most.
  static readonly PAGE_DEFAULT = 20;
  static readonly PAGE_MAX = 50;
}

export = A2aProperties;
