// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_door.ts — THE ONE CHECK OF THE PORTAL'S AGENT PAGES
// (#3028).
//
// `/account-api` says which person's token this is. Whether they may do what
// they ask, of their delegation, their host, a request that waits for them
// or a standing approval, is the access-control policy's to say
// (`common/agent_administration.ts`). A page hands over what the person is
// to the object, and draws the answer.
//
// What is somebody else's is answered as what is not there: a 404 for an
// object with a page of its own, and a 400 for a row of a list.
//
// No route and no state.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');

type Json = any;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const STATUS: Record<string, number> = {
  'STS-AGENT-0248': HttpStatus.NOT_FOUND,
  'STS-AGENT-0411': HttpStatus.NOT_FOUND,
  'STS-AGENT-0206': HttpStatus.BAD_REQUEST,
  'STS-AGENT-0499': HttpStatus.BAD_REQUEST
};

/**
 * Asks who may do one thing on the portal's agent pages.
 */
class PortalAgentDoor {
  /**
   * The signed-in person, as the policy is asked about them.
   *
   * @param caller - the account API's caller
   * @returns the caller
   */
  static who(caller: AccountCaller | null): Json {
    helpers.log.debug("Entering PortalAgentDoor.who().");
    const out = require('../common/agent_administration').fromPortal(caller);
    helpers.log.debug("Leaving PortalAgentDoor.who().");
    return out;
  }

  /**
   * Whether this may be done. The answer is already sent when it may not.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param question - the object, the act, the caller and the facts
   * @param extra - more of a refusal's answer, given its code
   * @returns true when the policy permits it
   */
  static admit(ctx: AccountContext, res: Json, question: Json,
      extra?: (code: string) => Json): boolean {
    helpers.log.debug("Entering PortalAgentDoor.admit(). " + question.kind +
      ' ' + question.act);
    const refused = require('../common/agent_administration')
      .decide(question);
    if (refused) {
      const code = errorCodes.codeOf(refused);
      // error-code: none — the refusal's own code, read off it above
      ctx.refuse(res, STATUS[code] || HttpStatus.FORBIDDEN, code,
        refused.errors, extra && extra(code));
    }
    helpers.log.debug("Leaving PortalAgentDoor.admit(). " + !refused);
    return !refused;
  }
}

export = PortalAgentDoor;
