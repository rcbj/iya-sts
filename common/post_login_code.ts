// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';

// U8 (#2013): the sign-in already knows whether the person holds TOTP, HOTP
// or Yubico OTP, but no passkey. Reuse the post-login passkey registration
// act; this kind supplies only the independent trigger and timing.

import helpers = require('./helpers');
import Kinds = require('./post_login_kinds');

const log = helpers.log;
const ID = Kinds.CODE_TO_PASSKEY;

function kindOf(credentials: any): any {
  return {
    id: ID, exposure: 'other',
    enabledIn(profile: Record<string, any>): boolean {
      return profile.codeEnabled === true;
    },
    turnedOn(profile: Record<string, any>): Record<string, any> {
      return Object.assign({}, profile, { codeEnabled: true });
    },
    timing(rules: Record<string, any>): { snoozeDays: number;
                                          graceDays: number } {
      return { snoozeDays: Number(rules.codeSnoozeDays) || 7,
               graceDays: Number(rules.codeGraceDays) || 0 };
    },
    due(username: string): Record<string, any> | null {
      log.debug('Entering PostLoginCode.due().');
      const demand = credentials.secondFactorDemand(username);
      const keys = credentials.keysOf(username) || [];
      const due = demand && demand.totp === true && demand.key !== true &&
                  keys.length === 0;
      log.debug('Leaving PostLoginCode.due(). ' + !!due);
      return due ? { reason: 'none', enforceable: false,
                     method: 'register', fallback: 'none' } : null;
    }
  };
}

import credentials = require('./credentials');
export = { kind: kindOf(credentials), kindOf: kindOf };
