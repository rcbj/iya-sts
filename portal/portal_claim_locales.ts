// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_claim_locales.ts — LANGUAGE-TAGGED CLAIMS (#1328).
//
// `/portal/claim-languages` is signed in. The person is the access token's
// subject, and no operation takes an identity from the request. One cell
// of stsLocalizedClaims is stored or removed. The directory is the
// claim-locales slot, filled by ldap, so this module never loads the
// directory (rule 1).
//
// A refusal stays in English. The page re-reads after a write.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import claimLocales = require('../common/claim_locales');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const FORM = ModelZod.body('account', 'postLocalizedClaims');

interface PortalClaimLocaleDeps {
  log: { debug(message: string): void };
}

/**
 * The languages of a person's name, address, profile and website, as
 * account API operations (#1328).
 */
class PortalClaimLocales {
  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the logger
   */
  constructor(private readonly deps: PortalClaimLocaleDeps) {
    deps.log.debug("Entering PortalClaimLocales.constructor().");
    deps.log.debug("Leaving PortalClaimLocales.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): PortalClaimLocaleDeps {
    helpers.log.debug("Entering PortalClaimLocales.defaultDeps().");
    helpers.log.debug("Leaving PortalClaimLocales.defaultDeps().");
    return { log: helpers.log };
  }

  /**
   * The person's languages, or why they cannot be read. A missing person
   * and an empty directory slot are different refusals.
   *
   * @param username - the signed-in person
   * @returns the read result
   */
  view(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalClaimLocales.view().");
    const read = claimLocales.read(username);
    log.debug("Leaving PortalClaimLocales.view()." +
      (read.ok ? "" : " " + read.reason));
    return read;
  }

  /**
   * Stores or removes one cell. The person is the caller.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param username - the signed-in person
   * @param body - the flat cell
   * @returns the answer
   */
  post(ctx: AccountContext, res: Json, username: string,
       body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalClaimLocales.post().");
    const written = claimLocales.writeCell(username, body || {});
    if (!written.ok) {
      const malformed = written.reason === 'malformed';
      const status = written.reason === 'noslot' ?
        HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST;
      log.debug("Leaving PortalClaimLocales.post(). Refused.");
      return ctx.refuse(res, status, malformed ? 'STS-ACCOUNT-0100'
                                               : 'STS-ACCOUNT-0101',
        written.error || 'That could not be stored.');
    }
    const removing = body && (body.remove === true ||
      body.remove === 'true' || body.remove === 'on' ||
      body.remove === '1');
    const address = body && body.claim === 'address';
    const addressBlank = !body ||
      ['formatted', 'street_address', 'locality', 'region',
       'postal_code', 'country'].every(function (member: string): boolean {
        return String(body[member] || '') === '';
      });
    const gone = !!removing ||
      (!address && String((body && body.value) || '') === '') ||
      (address && addressBlank);
    log.debug("Leaving PortalClaimLocales.post(). Stored.");
    return ctx.json(res, 200, { ok: true, message: gone
      ? 'That language was removed.' : 'That language was saved.' });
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
    log.debug("Entering PortalClaimLocales.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/localized-claims',
        operationId: 'getLocalizedClaims', access: 'person',
        query: ModelZod.query('account', 'getLocalizedClaims'),
        handler: function (req, res, caller: AccountCaller): unknown {
          const read = self.view(caller.username);
          if (read.ok) {
            return ctx.json(res, 200, { claims: read.claims || {},
              offered: read.offered || [] });
          }
          if (read.reason === 'missing') {
            return ctx.refuse(res, 400, 'STS-ACCOUNT-0101',
              read.error || 'That person is not in this realm.');
          }
          return ctx.refuse(res, 503, 'STS-ACCOUNT-0101',
            read.error || 'Localized claims cannot be read yet.');
        } },
      { method: 'POST', path: ctx.BASE + '/localized-claims',
        operationId: 'postLocalizedClaims', access: 'person', body: FORM,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.post(ctx, res, caller.username, input.body);
        } }
    ];
    log.debug("Leaving PortalClaimLocales.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalClaimLocales>(
  'portal/portal_claim_locales',
  () => new PortalClaimLocales(PortalClaimLocales.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Language-tagged claims, as account API operations (#1328).
 * @namespace
 */
export = {
  PortalClaimLocales: PortalClaimLocales,
  installInstance: (instance: PortalClaimLocales): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
