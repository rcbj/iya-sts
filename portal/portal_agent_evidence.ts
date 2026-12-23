// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_evidence.ts — THE PAGE A WORKLOAD-EVIDENCE LINK OPENS
// (#3028, section 18).
//
// An agent's owner, an operator of it or an administrator of the realm is
// mailed a link to `/portal/agent-evidence`, signs in as themselves, and says
// what runs behind one of the agent's SPIFFE credentials. The text is hashed
// and recorded as `attestWorkload` records it, and is not kept.
//
// THE LINK SIGNS NOBODY IN, which is why these operations are `person` and
// not `link`: the token says which request this is, and the access token says
// who is answering. `common/agent_evidence_mail.ts` compares the two and
// makes every other decision. The GET spends nothing.
//
// The token arrives in `X-Link-Token`, from the address's fragment, and goes
// back into the page's own form, as an address verification's does.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const DAY_MS = 24 * 60 * 60 * 1000;

const UNCONFIRMED_CODE = 'STS-AGENT-0273';
const UNCONFIRMED = 'The workload-evidence link could not be ' +
  'confirmed unused.';

const NO_LINK = 'This page is opened from the link in the message.';

// Who asked, rather than what was asked.
const NOT_THIS_PERSON = ['STS-AGENT-0270', 'STS-AGENT-0532'];

// The claim, or the register, could not answer.
const NOT_NOW = [UNCONFIRMED_CODE, 'STS-AGENT-0006'];

interface EvidenceDeps {
  log: { debug(message: string): void; error(message: string): void };
  links: () => Json;
  agents: () => Json;
  errorCodes: { codeOf(target: object): string; tag(code: string): string };
}

/**
 * The page a workload-evidence link opens (#3028).
 */
class PortalAgentEvidence {
  /**
   * Builds the module over the link and the register.
   *
   * @param deps - the link module, the register, the codes and the logger
   */
  constructor(private readonly deps: EvidenceDeps) {
    deps.log.debug("Entering PortalAgentEvidence.constructor().");
    deps.log.debug("Leaving PortalAgentEvidence.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes. Each is required
   * when it is first asked.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): EvidenceDeps {
    helpers.log.debug("Entering PortalAgentEvidence.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentEvidence.defaultDeps().");
    return {
      log: helpers.log,
      links: (): Json => require('../common/agent_evidence_mail'),
      agents: (): Json => require('../common/agents'),
      errorCodes: require('../common/error_codes')
    };
  }

  /**
   * The signed-in person's distinguished name, or '', which is nobody's
   * link.
   *
   * @param caller - the gate's caller
   * @returns the distinguished name
   */
  private dnOf(caller: AccountCaller | null): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentEvidence.dnOf().");
    const username = String((caller && caller.username) || '');
    const found = username ? this.deps.agents().person(username) : null;
    const dn = found && found.kind === 'person' ? String(found.dn) : '';
    log.debug("Leaving PortalAgentEvidence.dnOf(). " + !!dn);
    return dn;
  }

  /**
   * Answers a refusal, with the view the page draws it from.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param result - the refusal
   * @returns the answer
   */
  private refused(ctx: AccountContext, res: Json, result: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentEvidence.refused().");
    const code = this.deps.errorCodes.codeOf(result || {}) ||
      UNCONFIRMED_CODE;
    const status = NOT_NOW.indexOf(code) >= 0 ?
      HttpStatus.SERVICE_UNAVAILABLE : NOT_THIS_PERSON.indexOf(code) >= 0 ?
        HttpStatus.FORBIDDEN : HttpStatus.BAD_REQUEST;
    const errors = (result && result.errors) || [UNCONFIRMED];
    log.debug("Leaving PortalAgentEvidence.refused().");
    // error-code: none — the link's or the register's own, off the refusal
    return ctx.refuse(res, status, code, errors,
      { view: { kind: 'evidence', refused: errors.join(' ') } });
  }

  /**
   * Runs one operation. A register or a roster that cannot be read throws,
   * and that is a refusal.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param run - the operation
   * @returns the answer
   */
  private async guarded(ctx: AccountContext, res: Json,
                        run: () => Promise<unknown>): Promise<unknown> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentEvidence.guarded().");
    try {
      const out = await run();
      log.debug("Leaving PortalAgentEvidence.guarded().");
      return out;
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0273') +
        'workload-evidence link: a portal operation threw: ' +
        ((e && (e as Error).message) || e));
      log.debug("Leaving PortalAgentEvidence.guarded(). Threw.");
      return this.refused(ctx, res, null);
    }
  }

  /**
   * What the link asks for. Nothing is spent.
   *
   * @param ctx - the account API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the gate's caller
   * @returns the answer
   */
  private async look(ctx: AccountContext, req: Json, res: Json,
                     caller: AccountCaller | null): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentEvidence.look().");
    const token = String(req.headers['x-link-token'] || '');
    if (!token) {
      // Opened from the address bar or a bookmark: a page that says so, and
      // nothing was refused.
      log.debug("Leaving PortalAgentEvidence.look(). No link.");
      return ctx.json(res, HttpStatus.OK, { kind: 'evidence',
        refused: NO_LINK });
    }
    const seen = this.deps.links().look({ token: token,
      actorDn: this.dnOf(caller) });
    if (!seen || seen.ok !== true) {
      log.debug("Leaving PortalAgentEvidence.look(). Refused.");
      return this.refused(ctx, res, seen);
    }
    log.debug("Leaving PortalAgentEvidence.look().");
    return ctx.json(res, 200, {
      kind: 'evidence',
      agent: seen.agent,
      agentName: seen.name,
      credentials: seen.credentials,
      expiresAt: new Date(seen.expiresAt).toISOString(),
      token: token
    });
  }

  /**
   * Records what the person wrote, and spends the link.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the gate's caller
   * @param body - the checked body
   * @returns the answer
   */
  private async submit(ctx: AccountContext, res: Json,
                       caller: AccountCaller | null,
                       body: Json): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentEvidence.submit().");
    const username = String((caller && caller.username) || '');
    const done = await this.deps.links().submit({
      token: body.token,
      credential: body.credential,
      text: body.text,
      expiresAt: new Date(Date.now() + body.expiresInDays * DAY_MS)
        .toISOString(),
      actorDn: this.dnOf(caller),
      actor: username
    });
    if (!done || done.ok !== true) {
      log.debug("Leaving PortalAgentEvidence.submit(). Refused.");
      return this.refused(ctx, res, done);
    }
    log.debug("Leaving PortalAgentEvidence.submit().");
    return ctx.json(res, 200, {
      ok: true,
      message: ctx.translatorFor(username)
        .text('portalAgents.evidence.recorded'),
      view: { kind: 'evidence', submitted: true }
    });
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
    log.debug("Entering PortalAgentEvidence.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-evidence',
        operationId: 'getAgentEvidenceLink', tag: 'Workload evidence',
        access: 'person', linkToken: true,
        mirrors: 'GET ' + ctx.PORTAL + '/agent-evidence',
        handler: function (req, res, caller): unknown {
          return self.guarded(ctx, res,
            () => self.look(ctx, req, res, caller));
        } },
      { method: 'POST', path: ctx.BASE + '/agent-evidence',
        operationId: 'submitOwnAgentEvidence', tag: 'Workload evidence',
        access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + '/agent-evidence',
        body: ModelZod.body('account', 'submitOwnAgentEvidence'),
        handler: function (_req, res, caller, input): unknown {
          return self.guarded(ctx, res,
            () => self.submit(ctx, res, caller, input.body));
        } }
    ];
    log.debug("Leaving PortalAgentEvidence.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentEvidence>(
  'portal/portal_agent_evidence',
  () => new PortalAgentEvidence(PortalAgentEvidence.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The page a workload-evidence link opens (#3028).
 * @namespace
 */
export = {
  PortalAgentEvidence: PortalAgentEvidence,
  installInstance: (instance: PortalAgentEvidence): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
