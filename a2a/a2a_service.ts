// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: a2a_service.ts
//
// ---------------------------------------------------------------------------
// WHERE A REALM PUBLISHES ITS AGENTS' A2A AGENT CARDS (#3721).
//
//   * `GET /a2a/agents/{id}/agent-card.json` — one signed card (A2A 1.0
//     sections 4.4.1, 8.4 and 8.6).
//   * `GET /a2a/registry/agents` — the cards a caller is shown, for an access
//     token of this realm. A2A names registries and defines none.
//   * `GET /a2a/jwks` — the keys the signatures are checked with.
//
// This service is not the agent: it answers no A2A message, and the card's
// own `supportedInterfaces` say where the agent does. So the card is not at
// `/.well-known/agent-card.json`, which is the agent's own host's.
//
// A CARD THE CALLER IS NOT SHOWN IS ANSWERED AS ONE THAT DOES NOT EXIST, in
// one body, whatever the reason: no such agent, no card, not shown, or an
// agent that may not work now.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import validation = require('../common/validation');
import agentCards = require('./agent_cards');
import A2aProperties = require('./properties');
import InstanceSlot = require('../common/instance_slot');
import HttpStatus = require('../common/http_status');

type Json = any;

interface A2aServiceDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  baseUrlOf: typeof helpers.baseUrlOf;
  cards: Json;
  agents(): Json;
  dpop(): Json;
  vcAgent(): Json;
}

const z = validation.z;
const types = validation.types;

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

const SEARCH_QUERY = z.object({
  skill: types.opt(types.text),
  tag: types.opt(types.text),
  q: types.opt(types.text),
  cursor: types.opt(z.string().regex(/^[0-9]{1,9}$/)),
  limit: types.opt(z.string().regex(/^[0-9]{1,3}$/))
});

/**
 * The three routes a realm publishes its Agent Cards at.
 */
class A2aService {
  /**
   * @param deps - the modules this one reads, some of them lazily
   */
  constructor(private readonly deps: A2aServiceDeps) {
    deps.log.debug("Entering A2aService.constructor().");
    deps.log.debug("Leaving A2aService.constructor().");
  }

  /**
   * The dependencies from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): A2aServiceDeps {
    helpers.log.debug("Entering A2aService.defaultDeps().");
    helpers.log.debug("Leaving A2aService.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      baseUrlOf: helpers.baseUrlOf,
      cards: agentCards,
      agents: (): Json => require('../common/agents'),
      dpop: (): Json => require('../oauth-oidc/dpop'),
      vcAgent: (): Json => {
        const VcAgent = require('../oid4vc/vc_agent');
        return new VcAgent(VcAgent.defaultDeps());
      }
    };
  }

  // One refusal, as JSON, which no cache keeps.
  private refuse(res: Json, status: number, error: string, code: string,
      why: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering A2aService.refuse(). " + code);
    // error-code: none — each caller names its own
    codes.mark(res, code);
    res.status(status).set('Cache-Control', 'no-store')
      .json({ error: error, error_description: why });
    log.debug("Leaving A2aService.refuse().");
  }

  private notFound(res: Json): void {
    const { log } = this.deps;
    log.debug("Entering A2aService.notFound().");
    this.refuse(res, HttpStatus.NOT_FOUND, 'not_found', 'STS-A2A-0006',
      'There is no Agent Card at this address.');
    log.debug("Leaving A2aService.notFound().");
  }

  private failed(res: Json, e: unknown): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering A2aService.failed().");
    log.error(codes.tag('STS-A2A-0005') + 'a2a: an Agent Card could not be ' +
              'answered: ' + ((e && (e as Error).message) || e));
    this.refuse(res, HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable',
      'STS-A2A-0005', 'The Agent Cards cannot be read now. Try again.');
    log.debug("Leaving A2aService.failed().");
  }

  // Who presents an access token of this realm, or null having answered.
  private callerOf(req: Json, res: Json): Json {
    const { log } = this.deps;
    log.debug("Entering A2aService.callerOf().");
    const presented = this.deps.dpop().presentedAccessToken(req, res,
      'the Agent Card registry', { requireVerified: true });
    if (!presented) {
      log.debug("Leaving A2aService.callerOf(). Refused.");
      return null;
    }
    const caller = this.deps.cards.callerFrom(
      this.deps.vcAgent().callerOf(presented));
    if (!caller) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      this.refuse(res, HttpStatus.UNAUTHORIZED, 'invalid_token',
        'STS-A2A-0010', 'This access token names nobody of this realm, or ' +
        'it was revoked.');
    }
    log.debug("Leaving A2aService.callerOf(). " + !!caller);
    return caller;
  }

  /**
   * `GET /a2a/agents/{id}/agent-card.json`.
   *
   * @param req - the request
   * @param res - the response
   */
  async card(req: Json, res: Json): Promise<void> {
    const { log, cards } = this.deps;
    log.debug("Entering A2aService.card().");
    const id = String(req.params.id || '').toLowerCase();
    const on = cards.enabled();
    const held = on && UUID.test(id) ? this.deps.agents().one(id) : null;
    const open = !!held && !!held.card && held.cardVisibility === 'everybody';
    // Everybody is shown an open one, whatever they present. Otherwise the
    // token is judged before anything is said of the card, so that a refused
    // one does not tell whether there is a card.
    const asks = on && !open && !!req.headers.authorization;
    const caller = asks ? this.callerOf(req, res) : null;
    if (asks && !caller) {
      log.debug("Leaving A2aService.card(). Refused.");
      return;
    }
    if (!held || !held.card || (!open && !caller)) {
      this.notFound(res);
      log.debug("Leaving A2aService.card(). None.");
      return;
    }
    const made = cards.works(held) && (open || cards.readable(caller, held))
      ? await cards.published(held, this.deps.baseUrlOf(req)) : null;
    if (!made) {
      this.notFound(res);
      log.debug("Leaving A2aService.card(). Not shown.");
      return;
    }
    // Weak: another start signs the same card with other bytes.
    const etag = 'W/"' + made.etag.slice(0, 32) + '"';
    res.set('ETag', etag).set('Cache-Control', (open ? 'public' : 'private') +
      ', max-age=' + this.deps.config.value('a2a.cardMaxAgeS'));
    if (!open) {
      res.vary('Authorization');
    }
    if (String(req.headers['if-none-match'] || '').split(',')
      .some((one) => one.trim() === etag)) {
      res.status(HttpStatus.NOT_MODIFIED).end();
      log.debug("Leaving A2aService.card(). Not modified.");
      return;
    }
    res.status(HttpStatus.OK).json(made.card);
    log.debug("Leaving A2aService.card().");
  }

  /**
   * `GET /a2a/registry/agents`.
   *
   * @param req - the request
   * @param res - the response
   */
  registry(req: Json, res: Json): void {
    const { log, cards } = this.deps;
    log.debug("Entering A2aService.registry().");
    if (!cards.enabled()) {
      this.notFound(res);
      log.debug("Leaving A2aService.registry(). Off.");
      return;
    }
    const caller = this.callerOf(req, res);
    if (!caller) {
      log.debug("Leaving A2aService.registry(). Refused.");
      return;
    }
    const query = validation.check(req, 'query', SEARCH_QUERY);
    const limit = query.ok
      ? Number(query.value.limit || A2aProperties.PAGE_DEFAULT) : 0;
    if (!query.ok || limit < 1 || limit > A2aProperties.PAGE_MAX) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'invalid_request',
        'STS-A2A-0009', 'skill, tag and q are each a text given once, cursor ' +
        'is the `next` of the page before, and limit is 1 to ' +
        A2aProperties.PAGE_MAX + '.');
      log.debug("Leaving A2aService.registry(). Query.");
      return;
    }
    const base = this.deps.baseUrlOf(req);
    const found = cards.search(Object.assign({}, query.value, {
      limit: limit, cursor: Number(query.value.cursor || 0) }), caller, base);
    res.set('Cache-Control', 'no-store').json({ agents: found.agents,
      next: found.next === null ? null : String(found.next) });
    log.debug("Leaving A2aService.registry(). " + found.agents.length);
  }

  /**
   * Registers the three routes.
   *
   * @param app - the express app
   */
  registerRoutes(app: Json): void {
    const { log, cards } = this.deps;
    log.debug("Entering A2aService.registerRoutes().");
    const answered = (work: (req: Json, res: Json) => unknown) =>
      (req: Json, res: Json): Promise<void> => Promise.resolve()
        .then(() => work(req, res)).then(() => undefined, (e: unknown) => {
          log.debug("Caught in A2aService.registerRoutes(): " +
            ((e && (e as Error).message) || e));
          this.failed(res, e);
        });
    app.get(agentCards.AgentCards.CARD_ROUTE,
      answered((req, res) => this.card(req, res)));
    app.get('/a2a/registry/agents',
      answered((req, res) => this.registry(req, res)));
    app.get(agentCards.AgentCards.KEYS_PATH, answered(async (_req, res) => {
      if (!cards.enabled()) {
        this.notFound(res);
        return;
      }
      res.set('Cache-Control', 'no-store')
        .type('application/jwk-set+json')
        .send(JSON.stringify(await cards.keys()));
    }));
    log.debug("Leaving A2aService.registerRoutes().");
  }
}

const slot = new InstanceSlot<A2aService>('a2a/a2a_service',
  () => new A2aService(A2aService.defaultDeps()), () => undefined,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Where a realm publishes its agents' A2A Agent Cards (#3721).
 *
 * @namespace
 */
export = {
  A2aService: A2aService,
  registerRoutes: slot.forward('registerRoutes'),
  installInstance: (instance: A2aService): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin()
};
