// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_settings.ts
//
// ---------------------------------------------------------------------------
// WHAT A REALM SAYS ABOUT THE KINDRED AGENT IDENTITY FRAMEWORK (#3625;
// draft-lundholm-kaif-00), read in the ambient realm at each use.
//
// THE CLOCK SKEW IS NOT THE DRAFT'S FIXED 10 SECONDS (section 9.2 says "not
// configurable"): rcbj, 2026-12-29, has it 1 to 300, 10 by default, and an
// application's own value wins over the realm's.
//
// A library (rule 3): it registers no route and holds no state.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import applications = require('../common/applications');

const { log } = helpers;

/**
 * The realm's KAIF settings.
 */
class KaifSettings {
  /** The draft's revision, as `oauth2.kaif` names it. */
  static readonly REVISION = '00';

  /**
   * Whether this realm speaks KAIF.
   *
   * @returns true only while `oauth2.kaif` names the revision written here
   */
  static enabled(): boolean {
    log.debug("Entering KaifSettings.enabled().");
    const on = config.value('oauth2.kaif') === KaifSettings.REVISION;
    log.debug("Leaving KaifSettings.enabled(). " + on);
    return on;
  }

  /**
   * Whether a client has to authenticate beside the agent's JWT-SVID.
   *
   * @returns false only where the realm said `optional`
   */
  static clientAuthenticates(): boolean {
    log.debug("Entering KaifSettings.clientAuthenticates().");
    const out = config.value('oauth2.kaifClientAuthentication') !==
      'optional';
    log.debug("Leaving KaifSettings.clientAuthenticates(). " + out);
    return out;
  }

  /**
   * How far a clock may be off.
   *
   * @param clientId - the application asking, or '' when none is known
   * @returns the application's own seconds, or the realm's
   */
  static clockSkew(clientId: string): number {
    log.debug("Entering KaifSettings.clockSkew().");
    const own = clientId ? applications.kaifClockSkewOf(clientId) : null;
    const out = own === null ? Number(config.value('oauth2.kaifClockSkewS'))
      : own;
    log.debug("Leaving KaifSettings.clockSkew(). " + out);
    return out;
  }
}

export = KaifSettings;
