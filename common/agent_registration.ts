// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_registration.ts
//
// ---------------------------------------------------------------------------
// AN AGENT REGISTERS ITSELF (#3309, part of #3028).
//
// RFC 7591 lets a client register, and no specification says how an agent
// does. `POST /oauth2/register` takes one extension member,
// `agent_registration`, and makes the client AND a pending agent that holds
// it. `docs/v1.3.x/agent-registration.md` is the specification of the
// member: a change to what is read here is a change to that page.
//
// A REGISTRATION IS A REQUEST AND NEVER A PERMISSION.
//
// * The agent is made pending, and nobody issues a pending agent a token.
// * Its owner and sponsor are the person the realm names in
//   `agents.registrationSponsor`, never the ones the request names. While
//   the realm names nobody, the member is not understood here, as RFC 7591
//   section 2 has it, and no agent is made.
// * What it asks for — an owner, a sponsor, operations, resources — stays on
//   the client's own registration for whoever decides. The sponsor it names
//   is ASKED (`agent_handover.ts`), and becomes it by accepting.
// * A person is named only in a trusted software statement. Anybody can send
//   the JSON, and it would say who exists here and mail them.
//
// WHO MAY is the access-control policy's (`register` on an `agent`), told
// whether the description came in a trusted software statement.
//
// ONE AT A TIME IN A REALM, under one claim every node shares: the limit on
// registrations that wait is counted, and a client id looked for, before
// either is written. A software that says which instance it is gets a client
// id made of that, so the same instance twice is one agent.
//
// BOTH OR NEITHER. What fails part way ends the agent and removes the
// client.
//
// A library. It registers no route and keeps no rows of its own.
// ---------------------------------------------------------------------------

import stsCrypto = require('./crypto');
import helpers = require('./helpers');
import config = require('./config');
import errorCodes = require('./error_codes');
import HttpStatus = require('./http_status');
import CommonProperties = require('./properties');

type Json = any;

const MEMBER = 'agent_registration';

const VERSION = '1';

const VERSIONS_MEMBER = 'agent_registration_versions_supported';

/** Who made an agent that registered itself, before the client's id. */
const MADE_BY = 'urn:sts:agent-registration:';

const LOCK_SCOPE = 'agents.registration';

const TEXTS = Object.freeze({
  name: CommonProperties.AGENT_DISPLAY_NAME_MAX,
  purpose: CommonProperties.AGENT_TEXT_MAX,
  description: CommonProperties.AGENT_TEXT_MAX,
  instance_id: CommonProperties.AGENT_DISPLAY_NAME_MAX,
  owner: CommonProperties.AGENT_DISPLAY_NAME_MAX,
  sponsor: CommonProperties.AGENT_DISPLAY_NAME_MAX
});

const LISTS = Object.freeze(['operations', 'resources']);

const PEOPLE = Object.freeze(['owner', 'sponsor']);

const CONTROL = /[\u0000-\u001F\u007F]/;

const LATER = 'The agent could not be registered. Try again.';

interface Refused {
  ok: false;
  status: number;
  error: string;
  description: string;
  errorCode: string;
}

interface RegistrationDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  setting(key: string): Json;
  agents(): Json;
  applications(): Json;
  governance(): Json;
  administration(): Json;
  audit(): Json;
  withLock(fn: (lock: Json) => Promise<Json>): Promise<Json>;
}

/**
 * Makes a client and the pending agent that holds it in one registration.
 */
class AgentRegistration {
  static readonly MEMBER = MEMBER;
  static readonly VERSION = VERSION;
  static readonly VERSIONS_MEMBER = VERSIONS_MEMBER;
  static readonly MADE_BY = MADE_BY;

  private readonly deps: RegistrationDeps;

  /**
   * @param deps - what a test puts in place of the modules
   */
  constructor(deps?: Partial<RegistrationDeps>) {
    helpers.log.debug("Entering AgentRegistration.constructor().");
    this.deps = Object.assign(AgentRegistration.defaultDeps(), deps || {});
    helpers.log.debug("Leaving AgentRegistration.constructor().");
  }

  /**
   * The modules, required when they are asked: this file is read by the
   * authorization server, which most of them read too.
   *
   * @returns the dependencies
   */
  static defaultDeps(): RegistrationDeps {
    helpers.log.debug("Entering AgentRegistration.defaultDeps().");
    const out: RegistrationDeps = {
      log: helpers.log,
      errorCodes: errorCodes,
      setting: (key) => config.value(key),
      agents: () => require('./agents'),
      applications: () => require('./applications'),
      governance: () => require('./agent_governance'),
      administration: () => require('./agent_administration'),
      audit: () => require('./audit'),
      withLock: (fn) => require('./registration_lock').withLock('realm', fn,
        LOCK_SCOPE)
    };
    helpers.log.debug("Leaving AgentRegistration.defaultDeps().");
    return out;
  }

  // One refusal, as the registration endpoint answers it.
  private refuse(code: string, status: number, error: string,
      description: string): Refused {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.refuse(). " + code);
    log.debug("Leaving AgentRegistration.refuse().");
    return { ok: false, status: status, error: error,
             description: description, errorCode: code };
  }

  /**
   * The person who answers for an agent that registers itself.
   *
   * @returns the username, or '' where the realm takes no such registration
   */
  sponsor(): string {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.sponsor().");
    const out = String(this.deps.setting('agents.registrationSponsor') || '')
      .trim();
    log.debug("Leaving AgentRegistration.sponsor(). " + !!out);
    return out;
  }

  /**
   * Whether a registration describes an agent this realm would make.
   *
   * @param metadata - the client metadata
   * @returns true where the member is there and the realm understands it
   */
  asked(metadata: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.asked().");
    const yes = !!metadata && metadata[MEMBER] !== undefined &&
      this.sponsor() !== '';
    log.debug("Leaving AgentRegistration.asked(). " + yes);
    return yes;
  }

  /**
   * What the authorization server's metadata says about the extension.
   *
   * @returns the member, or nothing where the realm does not take it
   */
  advertised(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.advertised().");
    const out = this.sponsor() ? { [VERSIONS_MEMBER]: [VERSION] } : {};
    log.debug("Leaving AgentRegistration.advertised().");
    return out;
  }

  /**
   * What is wrong with the member, as the specification has it.
   *
   * @param given - the member's value
   * @returns a sentence, or null
   */
  static problem(given: Json): string | null {
    helpers.log.debug("Entering AgentRegistration.problem().");
    const row = given && typeof given === 'object' && !Array.isArray(given)
      ? given : null;
    let out: string | null = null;
    if (!row) {
      out = 'must be an object.';
    } else if (row.version !== VERSION) {
      out = 'version must be "' + VERSION + '".';
    } else {
      const known = ['version'].concat(Object.keys(TEXTS), LISTS);
      const odd = Object.keys(row).filter((key) => known.indexOf(key) < 0);
      const texts = Object.keys(TEXTS).filter(function (key): boolean {
        const value = row[key];
        const most = (TEXTS as Record<string, number>)[key];
        return value !== undefined && (typeof value !== 'string' ||
          !value.trim() || value.length > most || CONTROL.test(value));
      });
      const lists = LISTS.filter(function (key): boolean {
        const value = row[key];
        return value !== undefined && (!Array.isArray(value) ||
          value.length > CommonProperties.AGENT_DELEGATION_LIST_MAX ||
          value.some((one: Json) => typeof one !== 'string' || !one.trim() ||
            one.length > CommonProperties.AGENT_DELEGATION_VALUE_MAX ||
            CONTROL.test(one)));
      });
      if (odd.length) {
        out = 'has a member that version ' + VERSION + ' does not define.';
      } else if (row.name === undefined || row.purpose === undefined) {
        out = 'needs a name and a purpose.';
      } else if (texts.length) {
        out = texts[0] + ' must be a text of at most ' +
          (TEXTS as Record<string, number>)[texts[0]] + ' characters.';
      } else if (lists.length) {
        out = lists[0] + ' must be a list of at most ' +
          CommonProperties.AGENT_DELEGATION_LIST_MAX + ' texts.';
      }
    }
    helpers.log.debug("Leaving AgentRegistration.problem(). " + !!out);
    return out;
  }

  /**
   * The client id of an instance of a software that says which one it is.
   *
   * @param metadata - the client metadata
   * @param statement - the software statement as it was resolved, or null
   * @returns the end of a client id, or '' for one to be drawn
   */
  static instance(metadata: Json, statement: Json): string {
    helpers.log.debug("Entering AgentRegistration.instance().");
    const id = metadata[MEMBER].instance_id;
    // Who said it is part of it, so an unsigned request cannot take the
    // place of a publisher's instance.
    const vouched = AgentRegistration.vouched(statement);
    const out = id === undefined ? '' : 'agent-' +
      stsCrypto.sha256Base64Url(Buffer.from(JSON.stringify([
        vouched ? String(statement.publisher || '') : '',
        String((vouched ? statement.softwareId : metadata.software_id) || ''),
        vouched, id]), 'utf8'));
    helpers.log.debug("Leaving AgentRegistration.instance(). " + !!out);
    return out;
  }

  /**
   * Whether a publisher this realm trusts signed the agent's description.
   *
   * @param statement - the software statement as it was resolved, or null
   * @returns whether one did
   */
  static vouched(statement: Json): boolean {
    helpers.log.debug("Entering AgentRegistration.vouched().");
    const yes = !!statement && statement.trusted === true &&
      statement.agentRegistration === true;
    helpers.log.debug("Leaving AgentRegistration.vouched(). " + yes);
    return yes;
  }

  /**
   * Judges a registration that describes an agent, before anything is
   * written.
   *
   * @param metadata - the client metadata
   * @param statement - the software statement as it was resolved, or null
   * @returns the refusal, or null
   */
  refusal(metadata: Json, statement: Json): Refused | null {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.refusal().");
    const vouched = AgentRegistration.vouched(statement);
    const administration = this.deps.administration();
    // Who may is decided before anything of the body is judged.
    const barred = administration.decide({ kind: 'agent', id: '',
      act: 'register', door: 'registration',
      caller: administration.describe({ name: '', kind: 'application',
        standing: ['registrant'], door: 'registration' }),
      state: [vouched ? 'described-by-publisher' : 'described-by-anyone'] });
    let out: Refused | null = null;
    if (barred) {
      out = this.refuse(this.deps.errorCodes.codeOf(barred) ||
        'STS-AGENT-0890', HttpStatus.FORBIDDEN, 'access_denied',
        barred.errors.join(' '));
    } else {
      const wrong = AgentRegistration.problem(metadata[MEMBER]);
      if (wrong) {
        out = this.refuse('STS-AGENT-0891', HttpStatus.BAD_REQUEST,
          'invalid_client_metadata', MEMBER + ' ' + wrong);
      } else if (!vouched &&
          PEOPLE.some((key) => metadata[MEMBER][key] !== undefined)) {
        out = this.refuse('STS-AGENT-0892', HttpStatus.BAD_REQUEST,
          'invalid_client_metadata',
          MEMBER + ' names an owner or a sponsor only in a software ' +
          'statement this realm trusts.');
      }
    }
    log.debug("Leaving AgentRegistration.refusal(). " + !!out);
    return out;
  }

  // How many agents that registered themselves still wait to be decided.
  private waiting(sponsor: string): number {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.waiting().");
    const rules = this.deps.governance();
    // The register files an agent under each person who answers for it. The
    // owner stays one while a proposed sponsor may already have accepted.
    const out = this.deps.agents()
      .holders('steward', rules.keyOf(rules.dnOf(sponsor)))
      .filter((held: Json) => held.lifecycle === 'pending' &&
        String(held.createdBy || '').indexOf(MADE_BY) === 0).length;
    log.debug("Leaving AgentRegistration.waiting(). " + out);
    return out;
  }

  /**
   * Makes the pending agent, stores the client and ties the two together:
   * all of it, or none.
   *
   * @param input - `metadata`, `clientId`, and `store(agentId)`, which
   *   stores the client's registration and answers whether it did
   * @returns a promise of `{ ok: true, agentId }`, or the refusal
   */
  async make(input: { metadata: Json, clientId: string,
                      store: (agentId: string) => Json }):
      Promise<{ ok: true, agentId: string } | Refused> {
    const { log } = this.deps;
    log.debug("Entering AgentRegistration.make().");
    let out: Json;
    try {
      out = await this.deps.withLock((lock: Json) => lock.caughtUp
        ? this.together(input) : Promise.resolve({ locked: 'store' }));
    } catch (e) {
      log.error(this.deps.errorCodes.tag('STS-AGENT-0894') + 'an agent ' +
        'could not register itself: ' + ((e && (e as Error).stack) || e));
      out = { locked: 'store' };
    }
    if (out && out.locked) {
      out = this.refuse(out.locked === 'busy' ? 'STS-AGENT-0893'
        : 'STS-AGENT-0894', HttpStatus.SERVICE_UNAVAILABLE,
        'temporarily_unavailable', LATER);
    }
    log.debug("Leaving AgentRegistration.make(). " + out.ok);
    return out;
  }

  // `make()`, while no other registration of an agent runs in the realm.
  private async together(input: Json): Promise<Json> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentRegistration.together().");
    const agents = this.deps.agents();
    const applications = this.deps.applications();
    const sponsor = this.sponsor();
    const asked = input.metadata[MEMBER];
    if (this.waiting(sponsor) >=
        Number(this.deps.setting('agents.registrationsWaiting'))) {
      log.debug("Leaving AgentRegistration.together(). Full.");
      return this.refuse('STS-AGENT-0895',
        HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable',
        'As many agents wait to be decided as may. Try again later.');
    }
    if (applications.get(input.clientId)) {
      log.debug("Leaving AgentRegistration.together(). There already.");
      return this.refuse('STS-AGENT-0896', HttpStatus.BAD_REQUEST,
        'invalid_client_metadata',
        'That instance is registered already.');
    }
    const actor = { name: MADE_BY + input.clientId };
    const made = agents.act('create', { owner: sponsor, sponsor: sponsor,
      displayName: asked.name, purpose: asked.purpose,
      description: asked.description }, actor);
    if (made.ok !== true) {
      log.warn(codes.tag('STS-AGENT-0897') + 'an agent could not register ' +
        'itself (' + codes.codeOf(made) + '): ' + (made.errors || [])[0]);
      log.debug("Leaving AgentRegistration.together(). Not made.");
      return this.refuse('STS-AGENT-0897',
        HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable',
        LATER);
    }
    const id = String(made.agent.id);
    let stored = false;
    let problem = '';
    try {
      stored = !!input.store('urn:uuid:' + id);
      const bound = stored ? await agents.act('issueCredential', { id: id,
        kind: 'oauth-client', ref: input.clientId }, actor) : null;
      problem = !stored ? 'the client was not stored' :
        bound.ok === true ? '' : codes.codeOf(bound) + ' ' +
          (bound.errors || [])[0];
    } catch (e) {
      problem = String((e && (e as Error).message) || e);
    }
    if (problem) {
      this.undo(id, stored ? input.clientId : '', actor, problem);
      log.debug("Leaving AgentRegistration.together(). Undone.");
      return stored ? this.refuse('STS-AGENT-0897',
        HttpStatus.SERVICE_UNAVAILABLE, 'temporarily_unavailable', LATER) :
        this.refuse('STS-OAUTH-1003', HttpStatus.BAD_REQUEST,
          'invalid_client_metadata',
          'the client metadata could not be registered.');
    }
    this.deps.audit().record({ action: 'agent.register', outcome: 'success',
      actor: actor.name, target: id,
      detail: 'an agent registered itself and is pending',
      fields: { client: input.clientId } });
    await this.propose(id, asked.sponsor, actor);
    log.debug("Leaving AgentRegistration.together(). " + id);
    return { ok: true, agentId: 'urn:uuid:' + id };
  }

  // Takes back what a registration that failed part way had written.
  private undo(id: string, clientId: string, actor: Json,
      problem: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentRegistration.undo().");
    log.warn(codes.tag('STS-AGENT-0897') + 'the registration of an agent ' +
      'was taken back: ' + problem);
    const done = [this.deps.agents().act('terminate', { id: id }, actor)]
      .concat(clientId ? [this.deps.applications().deleteApplication(clientId,
        { actor: actor.name, undo: true })] : []);
    done.filter((one: Json) => !one || one.ok !== true).forEach((one) => {
      log.error(codes.tag('STS-AGENT-0898') + 'part of a registration that ' +
        'was taken back is still there (' + codes.codeOf(one) + '): agent ' +
        id + (clientId ? ', client ' + clientId : ''));
    });
    log.debug("Leaving AgentRegistration.undo().");
  }

  // Asks the person a publisher named to sponsor the agent. The answer to
  // the registration does not say whether there is such a person.
  private async propose(id: string, name: unknown, actor: Json):
      Promise<void> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentRegistration.propose().");
    if (name === undefined) {
      log.debug("Leaving AgentRegistration.propose(). Nobody named.");
      return;
    }
    let refused: Json = null;
    try {
      const out = await this.deps.agents().act('askSponsor',
        { id: id, sponsor: name }, actor);
      refused = out.ok === true ? null : codes.codeOf(out);
    } catch (e) {
      refused = String((e && (e as Error).message) || e);
    }
    if (refused) {
      log.warn(codes.tag('STS-AGENT-0899') + 'the sponsor that agent ' + id +
        ' asked for was not asked: ' + refused);
    }
    log.debug("Leaving AgentRegistration.propose().");
  }
}

const shared = new AgentRegistration();

/**
 * Agents that register themselves with RFC 7591 and one extension member.
 *
 * @namespace
 */
export = Object.assign(shared, { AgentRegistration: AgentRegistration });
