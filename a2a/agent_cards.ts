// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_cards.ts
//
// ---------------------------------------------------------------------------
// THE AGENT CARDS OF A REALM (#3721): what an agent's entry holds, what is
// published of it, and who is shown it.
//
// A LIBRARY (rule 3) and no store. The card is `stsAgentCard` on the
// agent's own entry, written by `common/agents.ts`'s `setCard` and nothing
// else, and `a2a/a2a_service.ts` has the routes.
//
// WHO SEES A CARD is `stsAgentCardVisibility`: nobody, which is what an
// absent value means; `registry`, whoever the access-control policy lets
// read the registry with a token of this realm; or `everybody`. A card is
// shown only while the agent policies let the agent work: one that is
// suspended, held or compromised is not advertised.
//
// WHAT IS PUBLISHED is the card as it was written, with one thing added. A
// card that says nothing of security is given this realm's authorization
// server, and each skill the scope named after it where the agent's own
// application has that permission. A card that says something is left as it
// is: the agent's operator knows what its endpoint accepts. The signature
// is over what is published.
//
// A SIGNED CARD IS KEPT IN THIS PROCESS, by everything that went into it, so
// a change of the card, the permissions, the address or the keys is another
// entry. Nothing expires from it: the oldest is dropped at the bound.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import AgentCard = require('./agent_card');
import A2aProperties = require('./properties');
import InstanceSlot = require('../common/instance_slot');

type Json = any;

interface AgentCardsDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  realmId(): string;
  // The realm's key set, and what signs a card with it.
  keySet(): Json;
  signers(): Json;
  curveSpecs(): Json;
  agents(): Json;
  applications(): Json;
  issuance(): Json;
  administration(): Json;
  platforms(): Json;
  platformKeys(platform: Json, kid: string): Promise<Json>;
}

/** What a request to change a card asks for, judged. */
type Judged = { ok: true, card: string, visibility: string } |
  { ok: false, code: string, errors: string[] };

const VISIBILITIES = Object.freeze(['nobody', 'registry', 'everybody']);
const CARD_PATH = '/a2a/agents/';
const CARD_FILE = '/agent-card.json';
const KEYS_PATH = '/a2a/jwks';
const DOOR = 'a2a';
// A card says something of the agent itself, on no delegation, which is what
// the agent policies know a credential about the agent as.
const ABOUT_ITSELF = 'agent-credential';
const HIDDEN: [string, string] = ['STS-A2A-0006', 'No such Agent Card.'];

/**
 * What a realm does with the Agent Cards of its agents.
 */
class AgentCards {
  static readonly VISIBILITIES = VISIBILITIES;
  static readonly KEYS_PATH = KEYS_PATH;
  static readonly CARD_ROUTE = CARD_PATH + ':id' + CARD_FILE;

  // What was signed, by everything that went into it. See the header.
  private readonly signed = new Map<string, Promise<Json>>();

  /**
   * @param deps - the modules this one reads, the registers' lazily
   */
  constructor(private readonly deps: AgentCardsDeps) {
    deps.log.debug("Entering AgentCards.constructor().");
    deps.log.debug("Leaving AgentCards.constructor().");
  }

  /**
   * The dependencies from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): AgentCardsDeps {
    helpers.log.debug("Entering AgentCards.defaultDeps().");
    helpers.log.debug("Leaving AgentCards.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      realmId: (): string => realms.currentId(),
      keySet: (): Json => helpers.stsKeysFor(),
      signers: (): Json => require('../common/credential_signer'),
      curveSpecs: (): Json => helpers.CURVE_KEY_SPECS,
      agents: (): Json => require('../common/agents'),
      applications: (): Json => require('../common/applications'),
      issuance: (): Json => require('../common/agent_issuance'),
      administration: (): Json => require('../common/agent_administration'),
      platforms: (): Json => require('../common/agent_platforms'),
      platformKeys: (platform: Json, kid: string): Promise<Json> =>
        require('../oauth-oidc/agent_platform_grant')
          .keySetOf(platform, kid)
    };
  }

  /**
   * Whether this realm publishes Agent Cards.
   *
   * @returns `a2a.enabled`
   */
  enabled(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCards.enabled().");
    log.debug("Leaving AgentCards.enabled().");
    return this.deps.config.value('a2a.enabled') !== false;
  }

  // -------------------------------------------------------------------------
  // WHAT AN AGENT'S ENTRY HOLDS.
  // -------------------------------------------------------------------------
  /**
   * What `setCard` is to write. A member that is absent leaves what is held,
   * and a card that is null or empty takes the card away.
   *
   * @param form - the body: `card`, an object or its JSON, and `visibility`
   * @param held - what the entry holds now: `card` and `cardVisibility`
   * @returns the two values, or the refusal
   */
  judged(form: Json, held: { card: string, cardVisibility: string }):
      Judged {
    const { log } = this.deps;
    log.debug("Entering AgentCards.judged().");
    const visibility = form.visibility === undefined ||
      form.visibility === '' ? held.cardVisibility || 'nobody'
      : String(form.visibility);
    if (VISIBILITIES.indexOf(visibility) < 0) {
      log.debug("Leaving AgentCards.judged(). Visibility.");
      return { ok: false, code: 'STS-A2A-0002', errors: ['An Agent Card is ' +
        'shown to nobody, registry or everybody.'] };
    }
    if (form.card === undefined) {
      log.debug("Leaving AgentCards.judged(). The visibility alone.");
      return { ok: true, card: held.card,
               visibility: visibility === 'nobody' ? '' : visibility };
    }
    let card: Json = form.card;
    if (typeof card === 'string' && card.trim()) {
      try {
        card = JSON.parse(card);
      } catch (e) {
        log.debug("Caught in AgentCards.judged(): " +
          ((e && (e as Error).message) || e));
        log.debug("Leaving AgentCards.judged(). Not JSON.");
        return { ok: false, code: 'STS-A2A-0001',
                 errors: ['The Agent Card is not JSON.'] };
      }
    }
    if (card === null || card === '' || (typeof card === 'string')) {
      log.debug("Leaving AgentCards.judged(). None.");
      return { ok: true, card: '', visibility: '' };
    }
    const checked = AgentCard.check(card);
    log.debug("Leaving AgentCards.judged(). " + checked.ok);
    // Somebody else's signature is not over what this realm publishes.
    return checked.ok ? { ok: true,
      card: stsCrypto.jcsCanonicalJson(AgentCard.signed(card)),
      visibility: visibility === 'nobody' ? '' : visibility }
      : { ok: false, code: 'STS-A2A-0001', errors: checked.errors };
  }

  /**
   * The card an entry holds, or null where it holds none that can be read.
   *
   * @param held - the agent, as the register holds it
   * @returns the card
   */
  cardOf(held: Json): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentCards.cardOf().");
    let card: Json = null;
    if (held && held.card) {
      try {
        const read = JSON.parse(held.card);
        card = AgentCard.check(read).ok ? read : null;
      } catch (e) {
        log.debug("Caught in AgentCards.cardOf(): " +
          ((e && (e as Error).message) || e));
      }
      if (!card) {
        // Written over LDAP, or by a build that allowed more.
        log.warn(codes.tag('STS-A2A-0003') + 'a2a: the Agent Card on agent ' +
                 held.identifier + ' is not one of A2A 1.0, so it is not ' +
                 'published.');
      }
    }
    log.debug("Leaving AgentCards.cardOf(). " + !!card);
    return card;
  }

  // The words a card is found by: each skill, each tag, and each word of
  // the names, without case.
  /**
   * What the directory's index files an agent's card under.
   *
   * @param held - the agent, as the register holds it
   * @returns `[kind, word]` pairs; none for a card nobody is shown
   */
  static filedUnder(held: Json): [string, string][] {
    // Asked of every entry the index files: no Entering/Leaving pair, which
    // would drown the log.
    if (!held.card || !held.cardVisibility) {
      return [];
    }
    let card: Json = null;
    try {
      card = JSON.parse(held.card);
    } catch (e) {
      helpers.log.debug("Caught in AgentCards.filedUnder(): " +
        ((e && (e as Error).message) || e));
    }
    const skills: Json[] = card && Array.isArray(card.skills)
      ? card.skills : [];
    const words = new Set<string>();
    [card && card.name].concat(skills.map((one: Json) => one && one.name))
      .forEach(function (name: unknown): void {
        AgentCards.words(name).forEach((word) => words.add(word));
      });
    const lists: [string, string[]][] = [
      ['card', card ? [''] : []],
      ['card-skill', skills.map((one: Json) => String(one && one.id))],
      ['card-tag', [].concat(...skills.map((one: Json) =>
        (one && one.tags) || []))],
      ['card-word', Array.from(words)]];
    return ([] as [string, string][]).concat(...lists.map(
      ([kind, values]) => Array.from(new Set(values.map((one) =>
        String(one).toLowerCase()))).map((one): [string, string] =>
        [kind, one])));
  }

  // The words of a name, without case. No Entering/Leaving pair, as above.
  private static words(name: unknown): string[] {
    return String(name || '').toLowerCase().split(/[^\p{L}\p{N}]+/u)
      .filter(Boolean);
  }

  // -------------------------------------------------------------------------
  // WHAT IS PUBLISHED.
  // -------------------------------------------------------------------------
  // The permissions of the agent's own application, which its card's skills
  // are matched with.
  private permissions(id: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentCards.permissions().");
    const client = this.deps.agents().clientOf(id);
    const applications = this.deps.applications();
    const entry = client ? applications.get(client) : null;
    const out = entry ? applications.permissionsOf(entry)
      .filter((one: Json) => !!one.id) : [];
    log.debug("Leaving AgentCards.permissions(). " + out.length);
    return out;
  }

  /**
   * The card with this realm's authorization server in it, where the card
   * itself says nothing of security.
   *
   * @param card - the stored card
   * @param id - the agent
   * @param base - the realm's base address
   * @returns the card
   */
  secured(card: Json, id: string, base: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentCards.secured().");
    const said = card.securitySchemes || card.securityRequirements ||
      card.skills.some((one: Json) => one.securityRequirements);
    if (said) {
      log.debug("Leaving AgentCards.secured(). As it is written.");
      return card;
    }
    const permissions = this.permissions(id);
    // NOTHING EMPTY IS PUBLISHED (#3721). The official A2A SDK (1.4.1) takes
    // every empty map and list out of a card before it checks a signature,
    // the REQUIRED ones too, which section 8.4.1 keeps; so a card holding
    // one is signed as the specification says and refused by that SDK. A
    // token of this realm can always ask for `openid`, so that is what an
    // agent with no permission of its own asks for.
    const scopes: Json = { openid: 'A token of this authorization server.' };
    permissions.forEach(function (one: Json): void {
      scopes[one.id] = String(one.description || one.name);
    });
    const metadata = base + '/.well-known/oauth-authorization-server';
    const token = base + '/oauth2/token';
    // One flow to a scheme, which is what the proto allows.
    const schemes: Json = {
      oauth2: { oauth2SecurityScheme: { oauth2MetadataUrl: metadata,
        flows: { authorizationCode: { authorizationUrl: base +
          '/oauth2/authorize', tokenUrl: token, pkceRequired: true,
          scopes: scopes } } } },
      oauth2ClientCredentials: { oauth2SecurityScheme: {
        oauth2MetadataUrl: metadata, flows: { clientCredentials: {
          tokenUrl: token, scopes: scopes } } } },
      openIdConnect: { openIdConnectSecurityScheme: {
        openIdConnectUrl: base + '/.well-known/openid-configuration' } }
    };
    // Any one of them, each with what is asked for.
    const needs = (list: string[]): Json[] => Object.keys(schemes)
      .map((name) => ({ schemes: { [name]: { list: list } } }));
    const out = Object.assign({}, card, { securitySchemes: schemes,
      securityRequirements: needs(['openid']),
      skills: card.skills.map(function (skill: Json): Json {
        const own = permissions.filter((one) => one.name === skill.id)[0];
        return own ? Object.assign({}, skill,
          { securityRequirements: needs([own.id]) }) : skill;
      }) });
    log.debug("Leaving AgentCards.secured(). " + permissions.length);
    return out;
  }

  // A card whose `capabilities` is empty says so with `streaming: false`,
  // which means the same and is not an empty map (`secured()` says why). No
  // Entering/Leaving pair: one comparison for each card published.
  private static capable(card: Json): Json {
    return Object.keys(card.capabilities || {}).length ? card :
      Object.assign({}, card, { capabilities: { streaming: false } });
  }

  // The algorithms this realm signs cards with.
  private algorithms(): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentCards.algorithms().");
    const said = this.deps.config.value('a2a.signingAlgorithms');
    const out = (Array.isArray(said) ? said : String(said || '').split(','))
      .map((one: string) => String(one).trim()).filter(Boolean);
    log.debug("Leaving AgentCards.algorithms(). " + out.join(' '));
    return out.length ? out : ['ES256'];
  }

  /**
   * An agent's card as this realm publishes it, signed.
   *
   * @param held - the agent, as the register holds it
   * @param base - the realm's base address
   * @returns a promise of `{ card, etag }`, or null where it holds no card
   */
  async published(held: Json, base: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentCards.published().");
    const stored = this.cardOf(held);
    if (!stored) {
      log.debug("Leaving AgentCards.published(). None.");
      return null;
    }
    const card = this.secured(AgentCards.capable(stored), held.identifier,
                              base);
    const signers: Json[] = [];
    for (const alg of this.algorithms()) {
      signers.push(await this.deps.signers().cardSignerForAsync(
        this.deps.keySet(), alg, this.deps.curveSpecs()));
    }
    const etag = stsCrypto.sha256Hex(Buffer.from([this.deps.realmId(), base]
      .concat(signers.map((one) => one.kid), AgentCard.canonical(card))
      .join('\n'), 'utf8'));
    let made = this.signed.get(etag);
    if (!made) {
      made = Promise.all(signers.map((one) => AgentCard.sign(card, one,
        base + KEYS_PATH))).then(function (signatures: Json[]): Json {
        return { etag: etag,
                 card: Object.assign({}, card, { signatures: signatures }) };
      });
      this.signed.set(etag, made);
      made.catch((e: Json) => {
        log.debug("Caught in AgentCards.published(): " +
          ((e && e.message) || e));
        this.signed.delete(etag);
      });
      if (this.signed.size > A2aProperties.CACHE_MAX) {
        this.signed.delete(this.signed.keys().next().value as string);
      }
    }
    const out = await made;
    log.debug("Leaving AgentCards.published(). " + etag.slice(0, 8));
    return out;
  }

  /**
   * The key set a signature of this realm's cards is checked with. The two
   * newest keys of each algorithm: a card signed with the older one may
   * still be cached, and two rotations take a key out.
   *
   * @returns a JWK Set
   */
  async keys(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentCards.keys().");
    const signers = this.deps.signers();
    // So the set is not empty before the first card is read.
    for (const alg of this.algorithms()) {
      await signers.cardSignerForAsync(this.deps.keySet(), alg,
                                       this.deps.curveSpecs());
    }
    const out = { keys: signers.cardPublicJwks(this.deps.keySet()) };
    log.debug("Leaving AgentCards.keys(). " + out.keys.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // WHO IS SHOWN IT.
  // -------------------------------------------------------------------------
  /**
   * Whether the agent policies let this agent work now.
   *
   * @param held - the agent, as the register holds it
   * @returns whether its card may be shown to anybody
   */
  works(held: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCards.works().");
    let yes = false;
    try {
      yes = this.deps.issuance().mayUse({ agentId: 'urn:uuid:' +
        held.identifier, door: DOOR, grant: ABOUT_ITSELF }, []).ok === true;
    } catch (e) {
      // What the register or the policies cannot say is not advertised.
      log.debug("Caught in AgentCards.works(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentCards.works(). " + yes);
    return yes;
  }

  /**
   * Whether the access-control policy lets this caller read this agent's
   * card. Nothing is audited: a page asks it of every card on it.
   *
   * @param caller - from `callerFrom()`, or null for nobody
   * @param held - the agent, as the register holds it
   * @returns whether they may
   */
  readable(caller: Json, held: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCards.readable().");
    const yes = !!caller && !!held.cardVisibility &&
      this.deps.administration().decide({ kind: 'agent-card',
        id: held.identifier, act: 'read', caller: caller,
        state: ['shown-to-' + held.cardVisibility], relations: [],
        preview: true, codes: { 'agent': HIDDEN, 'needs-write': HIDDEN }
      }) === null;
    log.debug("Leaving AgentCards.readable(). " + yes);
    return yes;
  }

  /**
   * Who asks, as the access-control policy is asked about them.
   *
   * @param who - what `VcAgent.callerOf()` read off a verified access token
   * @returns the caller, or null for nobody
   */
  callerFrom(who: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentCards.callerFrom().");
    const out = !who ? null : this.deps.administration().describe({
      name: who.name,
      kind: who.kind === 'application' ? 'application' : 'person',
      sub: who.kind === 'agent' ? 'urn:uuid:' + who.name : '',
      clientId: who.kind === 'application' ? who.name : '',
      realm: this.deps.realmId(), delegated: who.kind === 'delegated',
      standing: ['none'], door: DOOR });
    log.debug("Leaving AgentCards.callerFrom(). " + !!out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE REGISTRY. A2A 1.0 section 8.2 names curated registries and defines
  // no interface for one, so this one is this service's own. The directory's
  // index finds the cards; a page reads its own entries and no others, and
  // says no total, which would count cards the caller is not shown.
  // -------------------------------------------------------------------------
  /**
   * One page of the cards a caller is shown.
   *
   * @param asked - `skill`, `tag`, `q` (every word of it, in the names of
   *   the card and its skills), `cursor` and `limit`
   * @param caller - from `callerFrom()`
   * @param base - the realm's base address
   * @returns `{ agents, next }`; it throws where the register cannot be read
   */
  search(asked: Json, caller: Json, base: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentCards.search().");
    const wanted: [string, string][] = ([] as [string, string][]).concat(
      asked.skill ? [['card-skill', String(asked.skill).toLowerCase()]] : [],
      asked.tag ? [['card-tag', String(asked.tag).toLowerCase()]] : [],
      AgentCards.words(asked.q).map((one): [string, string] =>
        ['card-word', one]));
    const from = asked.cursor || 0;
    const first = wanted[0] || ['card', ''];
    const page = this.deps.agents().withCards(first[0], first[1], from,
                                              asked.limit);
    const agents: Json[] = [];
    page.rows.forEach((held: Json): void => {
      const filed = AgentCards.filedUnder(held);
      const card = wanted.every((one) => filed.some((other) =>
        one[0] === other[0] && one[1] === other[1])) &&
        this.works(held) && this.readable(caller, held)
        ? this.cardOf(held) : null;
      if (card) {
        agents.push({ id: held.identifier, name: card.name,
          description: card.description, version: card.version,
          skills: card.skills.map((one: Json) => ({ id: one.id,
            name: one.name, tags: one.tags })),
          url: AgentCards.urlOf(base, held.identifier) });
      }
    });
    const read = from + page.rows.length;
    log.debug("Leaving AgentCards.search(). " + agents.length);
    return { agents: agents,
             next: page.rows.length && read < page.total ? read : null };
  }

  /**
   * Where an agent's card is published.
   *
   * @param base - the realm's base address
   * @param id - the agent
   * @returns the URL
   */
  static urlOf(base: string, id: string): string {
    helpers.log.debug("Entering AgentCards.urlOf().");
    helpers.log.debug("Leaving AgentCards.urlOf().");
    return base + CARD_PATH + id + CARD_FILE;
  }

  // -------------------------------------------------------------------------
  // A CARD FROM ELSEWHERE.
  // -------------------------------------------------------------------------
  /**
   * Checks somebody's Agent Card against the keys of a platform this realm
   * already trusts, or against this realm's own.
   *
   * @param card - the card
   * @param platformId - the registration, or '' for this realm's own cards
   * @returns a promise of `{ ok, message, verified, alg, kid, conforms, errors }`
   */
  async verify(card: Json, platformId: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentCards.verify().");
    const checked = AgentCard.check(card);
    let document: Json = null;
    if (platformId) {
      const platform = this.deps.platforms().get(platformId);
      if (!platform || platform.status !== 'active') {
        log.debug("Leaving AgentCards.verify(). No such platform.");
        return this.deps.errorCodes.mark({ ok: false, errors: ['This realm ' +
          'has no active platform of that id.'] }, 'STS-A2A-0007');
      }
      try {
        document = await this.deps.platformKeys(platform, '');
      } catch (e) {
        log.debug("Caught in AgentCards.verify(): " +
          ((e && (e as Error).message) || e));
      }
      if (!document) {
        log.debug("Leaving AgentCards.verify(). No keys.");
        return this.deps.errorCodes.mark({ ok: false, errors: ['The keys of ' +
          'that platform could not be read. Try again.'] }, 'STS-A2A-0008');
      }
    } else {
      document = { keys: this.deps.signers().cardPublicJwks(
        this.deps.keySet()) };
    }
    const keys = require('../oauth-oidc/assertion_grant')
      .keysFrom(document).keys || [];
    const found = await AgentCard.verify(card, keys);
    log.debug("Leaving AgentCards.verify(). " + !!found);
    return { ok: true, message: found
      ? 'The signature of the card verifies with the key ' + found.kid + '.'
      : 'No signature of the card verifies with these keys.',
             verified: !!found, alg: found ? found.alg : null,
             kid: found ? found.kid : null, conforms: checked.ok,
             errors: checked.errors };
  }
}

const slot = new InstanceSlot<AgentCards>('a2a/agent_cards',
  () => new AgentCards(AgentCards.defaultDeps()), () => undefined,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The Agent Cards of a realm's agents (#3721).
 *
 * @namespace
 */
export = {
  AgentCards: AgentCards,
  installInstance: (instance: AgentCards): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  enabled: slot.forward('enabled'),
  judged: slot.forward('judged'),
  cardOf: slot.forward('cardOf'),
  published: slot.forward('published'),
  keys: slot.forward('keys'),
  works: slot.forward('works'),
  readable: slot.forward('readable'),
  callerFrom: slot.forward('callerFrom'),
  search: slot.forward('search'),
  verify: slot.forward('verify')
};
