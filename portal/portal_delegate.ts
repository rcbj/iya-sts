// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_delegate.ts — /portal/delegate, WHERE A PERSON NAMES THE ONE
// PARTY WHO MAY ACT FOR THEM (#108, 2026-09-23).
//
// RFC 8693 section 4.4's `may_act` "makes a statement that one party is
// authorized to become the actor and act on behalf of another party", and the
// owner's decision on #108 is that the statement is the PERSON's to make and
// nobody else's: it is `stsMayAct` on their own entry, the DN of a person or
// an application in this realm, and every access token issued about them
// carries it (`common/delegation_policy.ts`, `mayActClaimFor()`). A token
// exchange presenting one of those tokens is then refused, in every mode, for
// any actor the claim does not name. An administrator sets the same attribute
// from the person's /admin/users page and POST /admin-api/users/set-may-act.
//
// **SINCE #568 THESE ARE TWO `/account-api` OPERATIONS**, and the page is
// drawn in the browser by `web_delegate.ts`. **THE IDENTITY IS THE TOKEN'S
// AND THERE IS NO PARAMETER FOR IT** — the portal's rule (portal/CLAUDE.md):
// the body names the DELEGATE, never whose delegate it is.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import credentials = require('../common/credentials');
import ModelZod = require('../common/model_zod');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountAnswering<K extends keyof IyaApi.Account.Operations> =
  import('../types/account-api').AccountAnswering<K>;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

interface PortalDelegateDeps {
  log: { debug(message: string): void };
  credentials: Json;
}

// THE SEARCH'S QUERY (2026-10-20): what the person typed, by part of a
// `uid`. Its length below three is refused by the handler, with a code of
// its own, rather than by the schema: the page says why in the person's
// language, and a generic validation failure would not.
const SEARCH_QUERY = ModelZod.query('account', 'findDelegateCandidates');

// The fewest characters a search takes. The directory refuses fewer too
// (`ldap_server.js`, DELEGATE_CANDIDATE_MIN); this is the door's answer.
import PortalProperties = require('./properties');
const SEARCH_MIN = PortalProperties.SEARCH_MIN;

// THE SEARCH'S OWN BUDGET, PER WINDOW OF `security.rateLimitWindowS`
// (sixty seconds by default), counted across the cluster
// (`websecurity.attemptShared()`). Not the settings' five per identity,
// which are a guessing door's: the page asks after three idle seconds, so
// a person refining a name asks a few times a minute, and a sixth answer
// refused would be the page breaking. Thirty per person and 120 per
// address still stop a script walking the directory three letters at a
// time.
const SEARCH_LIMIT = { identity: 30, address: 120 };

const DELEGATE_FORM = ModelZod.body('account', 'setDelegate');

/**
 * `/portal/delegate`'s account API operations: the one party who may act for
 * the person, RFC 8693's `may_act` (#108).
 */
class PortalDelegate {
  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the modules the page reads and writes through
   */
  constructor(private readonly deps: PortalDelegateDeps) {
    deps.log.debug("Entering PortalDelegate.constructor().");
    deps.log.debug("Leaving PortalDelegate.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): PortalDelegateDeps {
    helpers.log.debug("Entering PortalDelegate.defaultDeps().");
    helpers.log.debug("Leaving PortalDelegate.defaultDeps().");
    return { log: helpers.log, credentials: credentials };
  }

  /**
   * The page's view: who may act for the person, what kind of entry that
   * is, and whether their account refuses delegation.
   *
   * @param username - the signed-in person
   * @returns `{ mayAct, delegate, notDelegated }`
   */
  view(username: string): Json {
    const { log, credentials } = this.deps;
    log.debug("Entering PortalDelegate.view().");
    const facts = credentials.delegationFactsFor(username) || {};
    const enabled = require('./portal_offers').delegationOn();
    log.debug("Leaving PortalDelegate.view().");
    return { mayAct: String(facts.mayAct || ''),
             delegate: facts.delegate
               ? { kind: String(facts.delegate.kind || '') } : null,
             notDelegated: !!facts.notDelegated,
             enabled: enabled };
  }

  /**
   * Names or clears the party who may act for the caller.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  change(ctx: AccountContext, res: AccountAnswering<'setDelegate'>,
         caller: AccountCaller,
         body: Json): unknown {
    const { log, credentials } = this.deps;
    log.debug("Entering PortalDelegate.change().");
    if (!require('./portal_offers').delegationOn()) {
      log.debug("Leaving PortalDelegate.change(). Turned off.");
      return ctx.refuse(res, 403, 'STS-PORTAL-0639',
        'Who may act for you is turned off (delegation.enabled).');
    }
    const who = caller.username;
    const named = String(body.action) === 'clear'
      ? '' : String(body.delegate || '').trim();
    const result = credentials.setMayAct(who, named);
    ctx.audit.record({
      category: 'authentication', action: 'portal.delegation.may-act',
      errorCode: result.ok ? undefined
        : (ctx.errorCodes.codeOf(result) || 'STS-PORTAL-0086'),
      actor: who, target: who, outcome: result.ok ? 'success' : 'failure',
      summary: (result.ok ? '' : 'could not ') + (named ? 'named ' + named +
               ' as the party who may act for them' : 'cleared the party ' +
               'who may act for them') + ' on /portal/delegate',
      detail: { delegate: named,
                errors: result.ok ? undefined : result.errors }
    });
    if (!result.ok) {
      log.debug("Leaving PortalDelegate.change(). Refused.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0086',
                        (result.errors || ['Not changed.'])[0],
                        { view: this.view(who) });
    }
    // THE SUCCESS MESSAGE IN THE PERSON'S LANGUAGE (#539).
    const t = ctx.translatorFor(who);
    log.debug("Leaving PortalDelegate.change(). " +
              (named ? "Named." : "Cleared."));
    return ctx.json(res, 200, { ok: true,
      message: named ? t.text('portalDelegate.doneSet')
                     : t.text('portalDelegate.doneCleared') });
  }

  /**
   * Finds the native people of this realm whose `uid` contains what the
   * caller typed (2026-10-20): at most ten, each `{ uid, cn, dn }`, and
   * `more` when more matched. Rate-limited, audited, and never about
   * anybody but people the caller could name anyway by typing their DN.
   *
   * @param ctx - the account API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param query - the checked query
   * @returns a promise of nothing
   */
  async search(ctx: AccountContext, req: Json,
               res: AccountAnswering<'findDelegateCandidates'>,
               caller: AccountCaller, query: Json): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalDelegate.search().");
    if (!require('./portal_offers').delegationOn()) {
      log.debug("Leaving PortalDelegate.search(). Turned off.");
      return ctx.refuse(res, 403, 'STS-PORTAL-0639',
        'Who may act for you is turned off (delegation.enabled).');
    }
    const out = await this.lookUp(ctx, req, res, caller, query,
      { action: 'portal.delegation.search', bucket: 'portal-delegate-search',
        looking: 'a delegate', page: '/portal/delegate',
        failed: 'portalDelegate.searchFailed',
        find: (typed: string): Json =>
          this.deps.credentials.findDelegateCandidates(caller.username,
            typed) });
    log.debug("Leaving PortalDelegate.search().");
    return out;
  }

  /**
   * One search for people, once somebody has decided that the caller may
   * make it: the length, the limit, the audit row and the answer.
   *
   * @param ctx - the account API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param query - the checked query
   * @param about - `action`, the audit row's; `bucket`, the limit's; and, for
   *   the row's sentence, what is `looking` for and on which `page`; and
   *   `failed`, the message for a directory that did not answer; and `find`,
   *   which asks it, answering `people` or `groups`
   * @returns a promise of nothing
   */
  async lookUp(ctx: AccountContext, req: Json, res: Json,
               caller: AccountCaller, query: Json,
               about: { action: string; bucket: string; looking: string;
                        page: string; failed: string;
                        find: (typed: string) => Json }
               ): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalDelegate.lookUp(). " + about.action);
    const who = caller.username;
    const typed = String(query.q || '').trim();
    const t = ctx.translatorFor(who);
    const record = function (outcome: string, code: string | undefined,
                             summary: string, detail: Json): void {
      log.debug("Entering record().");
      ctx.audit.record({
        category: 'authentication', action: about.action,
        errorCode: code, actor: who, target: who, outcome: outcome,
        summary: summary + ' on ' + about.page,
        detail: Object.assign({ query: typed }, detail)
      });
      log.debug("Leaving record().");
    };
    if (typed.length < SEARCH_MIN) {
      record('failure', 'STS-PORTAL-0620', 'could not search for ' +
             about.looking + ' with fewer than ' + SEARCH_MIN +
             ' characters', {});
      log.debug("Leaving PortalDelegate.lookUp(). Too short.");
      return ctx.refuse(res, 400, 'STS-PORTAL-0620',
                        t.text('portalDelegate.searchTooShort',
                               { min: SEARCH_MIN }));
    }
    const allowed = await ctx.websecurity.attemptShared(
      about.bucket, req, who, SEARCH_LIMIT);
    if (!allowed.ok) {
      const code = ctx.errorCodes.codeOf(allowed) || 'STS-PORTAL-0621';
      record('failure', code, 'was refused a search for ' + about.looking +
             ': too many', {});
      log.debug("Leaving PortalDelegate.lookUp(). Rate limited.");
      return ctx.refuse(res, 429, code, allowed.detail);
    }
    let found: Json = null;
    try {
      found = await about.find(typed);
    } catch (e) {
      log.debug("Caught in PortalDelegate.lookUp(): " +
                ((e && e.message) || e));
      found = null;
    }
    if (!found || !found.ok) {
      const code = (found && ctx.errorCodes.codeOf(found)) ||
        'STS-PORTAL-0622';
      record('failure', code, 'could not search for ' + about.looking,
             {});
      log.debug("Leaving PortalDelegate.lookUp(). The directory failed.");
      return ctx.refuse(res, 503, 'STS-PORTAL-0622',
                        t.text(about.failed));
    }
    if (found.groups) {
      record('success', undefined, 'searched for ' + about.looking + ' (' +
             found.groups.length + ' shown)', { shown: found.groups.length,
                                                more: !!found.more });
      log.debug("Leaving PortalDelegate.lookUp(). " + found.groups.length);
      return ctx.json(res, 200, { query: typed, groups: found.groups,
                                  more: !!found.more });
    }
    const people = (found.people || []).map(function (one: Json): Json {
      return { uid: String(one.uid || ''), cn: String(one.cn || ''),
               dn: String(one.dn || '') };
    });
    record('success', undefined, 'searched for ' + about.looking + ' (' +
           people.length + ' shown' + (found.more ? ', more matched' : '') +
           ')', { shown: people.length, more: !!found.more });
    log.debug("Leaving PortalDelegate.lookUp(). " + people.length);
    return ctx.json(res, 200, { query: typed, people: people,
                                more: !!found.more });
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
    log.debug("Entering PortalDelegate.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/delegate',
        operationId: 'getDelegate', access: 'person', query: ModelZod.query('account', 'getDelegate'),
        handler: function (req, res,
                           caller: AccountCaller): unknown {
          return ctx.json(res, 200, self.view(caller.username));
        } },
      { method: 'GET', path: ctx.BASE + '/delegate/candidates',
        operationId: 'findDelegateCandidates', access: 'person',
        query: SEARCH_QUERY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.search(ctx, req, res, caller, input.query);
        } },
      { method: 'POST', path: ctx.BASE + '/delegate',
        operationId: 'setDelegate', access: 'person',
        // Naming one is asked; clearing one is never waited for.
        recentAuthFor: function (body): boolean {
          return String((body || {}).action || '') !== 'clear';
        },
        body: DELEGATE_FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.change(ctx, res, caller, input.body);
        } }
    ];
    log.debug("Leaving PortalDelegate.accountOperations().");
    return rows;
  }
}

// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) — see
// `portal_certificates.ts`.
const slot = new InstanceSlot<PortalDelegate>(
  'portal/portal_delegate',
  () => new PortalDelegate(PortalDelegate.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * `/portal/delegate`'s account API operations (#108, #568).
 * @namespace
 */
export = {
  PortalDelegate: PortalDelegate,
  installInstance: (instance: PortalDelegate): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  lookUp: slot.forward('lookUp'),
  accountOperations: slot.forward('accountOperations')
};
