// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_accountability.ts — THE ACCOUNTABILITY RECORD, READ AND
// SIGNED BY THE PERSON WHO ANSWERS FOR THE REALM'S AGENTS (#3028, section 23).
//
// `/portal/agent-sponsorships/record`, drawn by `web_agent_accountability.ts`
// from the two operations below. It has no line of its own in the column:
// `/portal/agent-sponsorships` links to it for that one person.
//
// WHO MAY READ OR SIGN IT IS THE ACCESS-CONTROL POLICY'S to say, over the
// person `agents.accountablePerson` names (`common/agent_accountability.ts`).
//
// SIGNING NEEDS A RECENT SIGN-IN THAT A PHISHING SITE CANNOT REPEAT. This
// file says what the sign-in was and the policy says whether it is enough;
// where it is not, the answer carries `stepUp` and the runtime signs in
// again. The limit in seconds is `agents.approvalAuthenticationAgeS`, as for
// an approval.
//
// THE DIGEST COMES BACK FROM THE PAGE. Somebody signs what they were shown,
// and a record that changed in between is refused.
//
// Requiring this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');
import PortalAgentDoor = require('./portal_agent_door');

type Json = any;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;
type AccountOperation = import('../types/account-api').AccountOperation;

const UNREAD = 'The agents could not all be read. Ask again.';

const SIGN_IN = 'STS-AGENT-0728';

const STATUS: Record<string, number> = Object.freeze({
  'STS-AGENT-0728': HttpStatus.FORBIDDEN,
  'STS-AGENT-0729': HttpStatus.CONFLICT,
  'STS-AGENT-0730': HttpStatus.SERVICE_UNAVAILABLE,
  'STS-AGENT-0731': HttpStatus.CONFLICT,
  'STS-AGENT-0732': HttpStatus.FORBIDDEN });

interface AccountabilityDeps {
  log: typeof helpers.log;
  record: () => Json;
  stepUp: () => Json;
  authn: () => Json;
  limit: () => number;
  errorCodes: { codeOf(target: object): string; tag(code: string): string };
}

/**
 * The accountability record, for the person who signs it (#3028).
 */
class PortalAgentAccountability {
  /**
   * @param deps - the record, the sign-in's facts and the logger
   */
  constructor(private readonly deps: AccountabilityDeps) {
    deps.log.debug("Entering PortalAgentAccountability.constructor().");
    deps.log.debug("Leaving PortalAgentAccountability.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes. Each module is
   * required when it is first asked.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): AccountabilityDeps {
    helpers.log.debug("Entering PortalAgentAccountability.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentAccountability.defaultDeps().");
    return {
      log: helpers.log,
      record: (): Json => require('../common/agent_accountability'),
      stepUp: (): Json => require('../oauth-oidc/step_up'),
      authn: (): Json => require('../authn/authn'),
      limit: (): number => Number(require('../common/config')
        .value('agents.approvalAuthenticationAgeS')),
      errorCodes: require('../common/error_codes')
    };
  }

  // Sends a refusal of the record, with the sign-in it asks for.
  private refused(ctx: AccountContext, res: Json, refusal: Json): unknown {
    const { log, errorCodes } = this.deps;
    const code = errorCodes.codeOf(refusal || {}) || 'STS-AGENT-0730';
    log.debug("Entering PortalAgentAccountability.refused(). " + code);
    // error-code: none — the refusal's own code, read off it above
    const out = ctx.refuse(res, STATUS[code] || HttpStatus.FORBIDDEN, code,
      (refusal && refusal.errors) || [UNREAD], code === SIGN_IN ? { stepUp: {
        acrValues: 'phr', prompt: 'login', maxAge: this.deps.limit() } } : {});
    log.debug("Leaving PortalAgentAccountability.refused().");
    return out;
  }

  // The sign-in of this request's session, for the policy and the statement.
  private signIn(signOn: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentAccountability.signIn().");
    const limit = this.deps.limit();
    const out: Json = { age: null, limit: limit, classes: [], at: '',
                        methods: [] };
    if (signOn) {
      const steps = this.deps.stepUp();
      const elapsed = steps.assessSession({ acrValues: [], maxAge: limit },
        signOn).elapsed;
      if (Number.isFinite(elapsed)) {
        out.age = elapsed;
        out.at = new Date(Date.now() - elapsed * 1000).toISOString();
      }
      if (steps.assessSession({ acrValues: ['phr'], maxAge: null },
        signOn).met === true) {
        out.classes.push('phr');
      }
      out.methods = this.deps.authn().sessionView(signOn).methods || [];
    }
    log.debug("Leaving PortalAgentAccountability.signIn().");
    return out;
  }

  // The page's answer: the rows, the record and its comparison.
  private async view(query: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentAccountability.view().");
    const out = await this.deps.record().view(
      { page: (query || {}).page, check: 'true' });
    log.debug("Leaving PortalAgentAccountability.view().");
    return Object.assign({ kind: 'accountability' }, out);
  }

  /**
   * GET: one page of the record.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the gate's caller
   * @param query - `page`
   * @returns the answer
   */
  private async read(ctx: AccountContext, res: Json,
                     caller: AccountCaller | null, query: Json):
      Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentAccountability.read().");
    const refusal = this.deps.record().refusal(PortalAgentDoor.who(caller),
                                               'read');
    const out = refusal ? this.refused(ctx, res, refusal)
      : ctx.json(res, HttpStatus.OK, await this.view(query));
    log.debug("Leaving PortalAgentAccountability.read().");
    return out;
  }

  /**
   * POST: signs the record as it was shown.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the gate's caller
   * @param body - `{ digest }`
   * @returns the answer
   */
  private async sign(ctx: AccountContext, res: Json,
                     caller: AccountCaller | null, body: Json):
      Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentAccountability.sign().");
    const signed = await this.deps.record().sign(PortalAgentDoor.who(caller),
      String(body.digest || ''), this.signIn(caller && caller.signOn));
    if (!signed || signed.ok !== true) {
      log.debug("Leaving PortalAgentAccountability.sign(). Refused.");
      return this.refused(ctx, res, signed);
    }
    const username = String((caller && caller.username) || '');
    const out = ctx.json(res, HttpStatus.OK, { ok: true,
      message: ctx.translatorFor(username)
        .text('portalAgents.accountability.done'),
      view: await this.view({}) });
    log.debug("Leaving PortalAgentAccountability.sign().");
    return out;
  }

  // An answer that threw: nothing was signed that the page can show.
  private failed(ctx: AccountContext, res: Json, e: unknown): unknown {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentAccountability.failed().");
    log.error(errorCodes.tag('STS-AGENT-0730') + 'agents: the ' +
      'accountability record could not be read or signed: ' +
      ((e && (e as Error).message) || e));
    const out = ctx.refuse(res, HttpStatus.SERVICE_UNAVAILABLE,
                           'STS-AGENT-0730', UNREAD);
    log.debug("Leaving PortalAgentAccountability.failed().");
    return out;
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentAccountability.accountOperations().");
    const path = '/agent-sponsorships/record';
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + path,
        operationId: 'getAgentAccountabilityRecord',
        tag: 'Agent sponsorships', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + path,
        query: ModelZod.query('account', 'getAgentAccountabilityRecord'),
        handler: function (_req, res, caller, input): unknown {
          return self.read(ctx, res, caller, (input && input.query) || {})
            .catch((e: unknown) => self.failed(ctx, res, e));
        } },
      { method: 'POST', path: ctx.BASE + path,
        operationId: 'signAgentAccountabilityRecord',
        tag: 'Agent sponsorships', access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + path,
        body: ModelZod.body('account', 'signAgentAccountabilityRecord'),
        handler: function (_req, res, caller, input): unknown {
          return self.sign(ctx, res, caller, input.body)
            .catch((e: unknown) => self.failed(ctx, res, e));
        } }
    ];
    log.debug("Leaving PortalAgentAccountability.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentAccountability>(
  'portal/portal_agent_accountability',
  () => new PortalAgentAccountability(
    PortalAgentAccountability.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The accountability record, for the person who signs it (#3028).
 * @namespace
 */
export = {
  PortalAgentAccountability: PortalAgentAccountability,
  installInstance: (instance: PortalAgentAccountability): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
