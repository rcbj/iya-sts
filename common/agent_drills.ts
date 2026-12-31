// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_drills.ts
//
// ---------------------------------------------------------------------------
// A SHUTDOWN DRILL: DOES SUSPENDING THIS AGENT STOP IT (#3028, section 23)?
//
// The agent is suspended as anybody would suspend it. Each door that was
// open to it is then asked until it refuses, and the time is written down.
// The agent stays suspended for the seconds the caller asked for, five where
// they said nothing, and the doors go on being asked: one that answers again
// has not refused. In that time every other node hears of the suspension,
// and whoever runs the drill can try the agent itself. After that the agent,
// the delegations and the credentials that were active are active again.
//
// THE DOORS ARE ASKED FROM INSIDE, with the functions they ask themselves:
// the client's block at the token endpoint, the policy's answer for a token
// issued on each delegation, for a token presented at introspection, and for
// AuthZEN. The times are those of the node that ran the drill.
// `tests/protocol/sts_agent_governance.js` asks the doors over HTTP.
//
// THE SUSPENSION IS IN THE STORE BEFORE THE FIRST DOOR IS ASKED, and the
// restoration is an operation of its own after the last. A request's writes
// reach the store when it is answered, and this one is answered after the
// drill: until then no other process would have heard of either, and an
// agent served by another request worker would never have been stopped.
//
// THE RECORD IS WRITTEN BEFORE THE AGENT IS TOUCHED, as `running`. A node
// that stops halfway leaves a suspended agent whose last drill never
// finished, which a reader is shown as `unfinished`. Nothing resumes it:
// somebody looks and decides.
//
// WHAT IS RESTORED IS WHAT THE DRILL TOOK, no more. An agent that somebody
// else stopped meanwhile stays stopped, and a delegation revoked meanwhile
// stays revoked. Where anything the drill took cannot be given back, the
// agent is suspended again and the answer says so. The execution sessions
// end with any suspension; the agent opens a new one with its next token.
//
// A library. It registers no route.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import type governance = require('./agent_governance');
import stsCrypto = require('./crypto');
import claims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');

type Json = any;

const SCOPE = 'agents.drill';

/** Longer than a drill lasts: two at once are refused. */
const CLAIM_MS = 60 * 1000;

/** How long a door is asked, and how often until all have refused. */
const DOOR_MS = 5000;
const ASK_MS = 25;

/** How often they are asked after that. */
const HOLD_ASK_MS = 1000;

/** How many seconds the agent is kept suspended. */
const HOLD_S = 5;
const HOLD_MAX_S = 30;

/** Who asks AuthZEN's question in a drill. */
const ITSELF = { kind: 'pep', name: 'shutdown drill', clientId: '' };

const SECONDS = 'The seconds of a drill are a whole number from 0 to 30.';

/** The most delegations looked at; one policy answers for all of them. */
const DELEGATIONS = 20;

const BUSY = 'A shutdown drill of the agent is running. Try again in a ' +
  'minute.';

const NOT_READY = 'A shutdown drill is run on an active or restricted ' +
  'agent whose owner and sponsor are enabled, so that it can be restored.';

const NOT_RESTORED = 'The drill was run and the agent could not be ' +
  'restored as it was. It is suspended.';

interface DrillDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  governance: typeof governance;
  register(): Json;
  delegations(): Json;
  question(): Json;
  verdicts(): Json;
  /** AuthZEN's own decision about an agent. */
  authzen(): Json;
  claims: { claim(opts: Json): Promise<Json>;
            release(handle: Json): Promise<Json> };
  audit(): Json;
  /** Runs an operation of its own, and answers once the store holds it. */
  durably(name: string, work: () => Json): Promise<Json>;
  wait(ms: number): Promise<void>;
}

/** One door: its name, and whether it lets the agent act now. */
interface Door {
  door: string;
  open(): boolean;
}

/** One door's answer: how long until it refused, or null. */
interface Measured {
  door: string;
  ms: number | null;
}

/**
 * Shutdown drills (#3028).
 */
class AgentDrills {
  private readonly deps: DrillDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<DrillDeps>) {
    this.deps = Object.assign(AgentDrills.defaultDeps(), deps || {});
  }

  /**
   * The registers, the policy and the cluster's claims.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): DrillDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      governance: require('./agent_governance'),
      register: function (): Json {
        return require('./agents');
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      question: function (): Json {
        return require('./agent_question');
      },
      verdicts: function (): Json {
        return require('../xacml/agent_verdicts');
      },
      authzen: function (): Json {
        return require('../authzen/agent_decision');
      },
      claims: claims,
      audit: function (): Json {
        return require('./audit');
      },
      durably: function (name: string, work: () => Json): Promise<Json> {
        return writeScope.durably(name, work);
      },
      wait: function (ms: number): Promise<void> {
        return new Promise(function (resolve): void {
          setTimeout(resolve, ms);
        });
      }
    };
  }

  private refuse(code: string, sentence: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDrills.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.debug("Leaving AgentDrills.refuse(). " + code);
    return out;
  }

  // The live delegations to the agent, and with those from it, all of them.
  private delegationsOf(urn: string): { to: Json[], all: Json[] } {
    const { log } = this.deps;
    log.debug("Entering AgentDrills.delegationsOf().");
    const engine = this.deps.delegations();
    const now = Date.now();
    const seen = new Set<string>();
    const live = function (read: Json): Json[] {
      if (!read || read.ok !== true) {
        throw new Error('the delegations of the agent could not be read');
      }
      return read.relationships.filter(function (row: Json): boolean {
        const yes = row.status === 'active' && !seen.has(row.id) &&
          !(Date.parse(row.expiresAt) <= now);
        seen.add(row.id);
        return yes;
      });
    };
    const to = live(engine.delegatorsOf(urn));
    const all = to.concat(live(engine.delegatesOf(urn)));
    log.debug("Leaving AgentDrills.delegationsOf(). " + all.length);
    return { to: to, all: all };
  }

  // Each door of the agent that is open now.
  private doorsOf(urn: string, rows: Json[], credentials: Json[]): Door[] {
    const { log } = this.deps;
    log.debug("Entering AgentDrills.doorsOf().");
    const verdicts = this.deps.verdicts();
    const question = this.deps.question();
    const register = this.deps.register();
    const authzen = this.deps.authzen();
    const ask = (action: string, about: Json, questions: Json[]): boolean =>
      verdicts.ask({ action: action, about: question.gather(about),
                     questions: questions }).ok === true;
    const doors: Door[] = [];
    credentials.filter((one) => one.kind === 'oauth-client')
      .forEach(function (one): void {
        doors.push({ door: 'token endpoint, client ' + one.ref,
          open: () => !register.oauthClientBlock(one.ref) });
      });
    doors.push({ door: 'token endpoint, for itself',
      open: () => ask(verdicts.ACTION.RUN, { agentId: urn, only: 'agent' },
                      []) });
    rows.slice(0, DELEGATIONS).forEach(function (row): void {
      const about = { agentId: urn, relationshipId: row.id };
      doors.push({ door: 'token endpoint, delegation ' + row.id,
        open: () => ask(verdicts.ACTION.RUN,
                        Object.assign({ only: 'agent' }, about), []) });
      doors.push({ door: 'introspection, delegation ' + row.id,
        open: () => ask(verdicts.ACTION.USE, about, []) });
      doors.push({ door: 'AuthZEN, delegation ' + row.id,
        open: () => authzen.decide({ subject: { type: 'agent', id: urn },
          action: { name: row.operations[0] || '' },
          resource: { type: 'api',
            id: row.resources[0] || row.audiences[0] || '' },
          agent: { relationshipId: row.id } }, ITSELF)
          .verdict.permit === true });
    });
    const out = doors.filter((one) => one.open());
    log.debug("Leaving AgentDrills.doorsOf(). " + out.length);
    return out;
  }

  // Asks each door until all refuse and the agent was stopped long enough,
  // or the time is over.
  private async measure(doors: Door[], from: number, holdMs: number):
      Promise<Measured[]> {
    const { log } = this.deps;
    log.debug("Entering AgentDrills.measure().");
    const out = doors.map((one): Measured => ({ door: one.door, ms: null }));
    for (;;) {
      doors.forEach(function (one, i): void {
        const open = one.open();
        out[i].ms = open ? null : (out[i].ms === null ? Date.now() - from
          : out[i].ms);
      });
      const all = out.every((one) => one.ms !== null);
      const left = Math.max(holdMs, all ? 0 : DOOR_MS) -
        (Date.now() - from);
      if (left <= 0) {
        break;
      }
      await this.deps.wait(Math.min(left, all ? HOLD_ASK_MS : ASK_MS));
    }
    log.debug("Leaving AgentDrills.measure().");
    return out;
  }

  // Writes the record of a drill onto the agent.
  private record(id: string, drill: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDrills.record(). " + drill.state);
    const register = this.deps.register();
    const held = register.one(id);
    const done = !!held && register.write(Object.assign({}, held, {
      governance: Object.assign({}, held.governance,
        { drill: JSON.stringify(drill) }) })) === true;
    log.debug("Leaving AgentDrills.record(). " + done);
    return done;
  }

  /**
   * One drill. The register has asked whether this caller may run it.
   *
   * @param held - the agent
   * @param form - the body: `seconds`
   * @param caller - who runs it
   * @returns `{ ok, message, agent }`, or the refusal
   */
  async run(held: Json, form: Json, caller: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentDrills.run().");
    const id = held.identifier;
    const given = form && form.seconds;
    const seconds = given === undefined || given === null ? HOLD_S
      : Number(given);
    if (!Number.isInteger(seconds) || seconds < 0 || seconds > HOLD_MAX_S) {
      log.debug("Leaving AgentDrills.run(). Seconds.");
      return this.refuse('STS-AGENT-0007', SECONDS);
    }
    const claimed = await this.deps.claims.claim({ scope: SCOPE, value: id,
                                                   ttlMs: CLAIM_MS });
    if (!claimed || claimed.ok !== true) {
      log.debug("Leaving AgentDrills.run(). Not claimed.");
      return this.refuse('STS-AGENT-0725', BUSY);
    }
    let out: Json;
    try {
      out = await this.drill(id, seconds * 1000, caller);
    } finally {
      await this.deps.claims.release(claimed.handle);
    }
    log.debug("Leaving AgentDrills.run(). " + out.ok);
    return out;
  }

  // What `work` answers once the store holds what it wrote, or null where
  // the store did not take it: what it wrote is put back then.
  private async stored(name: string, work: () => Json): Promise<Json> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDrills.stored(). " + name);
    let out: Json = null;
    try {
      out = await this.deps.durably(name, work);
    } catch (e) {
      log.error(codes.tag('STS-AGENT-0006') + 'agents: ' + name +
        ' was not stored: ' + ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentDrills.stored(). " + !!out);
    return out;
  }

  private async drill(id: string, holdMs: number, caller: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentDrills.drill().");
    const register = this.deps.register();
    const held = register.one(id);
    const view = held ? register.viewOf(held) : {};
    if (!held || ['active', 'restricted'].indexOf(held.lifecycle) < 0 ||
        view.effectiveLifecycle !== held.lifecycle ||
        !this.deps.governance.stands(held.owner) ||
        !this.deps.governance.stands(held.sponsor)) {
      log.debug("Leaving AgentDrills.drill(). Not ready.");
      return this.refuse('STS-AGENT-0726', NOT_READY);
    }
    // Whoever may run the drill may have it suspend and restore: the parts
    // are this service's own acts, in that person's name.
    const by = { name: caller.name, realm: caller.realm, sub: caller.sub };
    const urn = 'urn:uuid:' + id;
    const rows = this.delegationsOf(urn);
    // One with no client of its own is let in through its hosts' (#3695).
    const credentials = view.credentials.concat(register.inheritedOf(held))
      .filter((one: Json) => one.status === 'active');
    const doors = this.doorsOf(urn, rows.to, credentials);
    const previous = this.deps.governance.drillOf(held.governance);
    const drill: Json = { id: stsCrypto.randomUuid(),
      at: new Date().toISOString(), by: caller.name, from: held.lifecycle,
      state: 'running', longestMs: null, doors: [],
      completedAt: (previous && previous.completedAt) || '' };
    let from = Date.now();
    const stopped = await this.stored('agents.drill.suspend', (): Json => {
      if (!this.record(id, drill)) {
        return null;
      }
      from = Date.now();
      const done = register.act('suspend', { id: id,
        reason: 'shutdown drill ' + drill.id }, by);
      if (done.ok !== true) {
        drill.state = 'not-restored';
        this.record(id, drill);
      }
      return done;
    });
    if (!stopped) {
      log.debug("Leaving AgentDrills.drill(). Not stored.");
      return this.refuse('STS-AGENT-0006', 'The agent could not be stored.');
    }
    if (stopped.ok !== true) {
      log.debug("Leaving AgentDrills.drill(). Not suspended.");
      return stopped;
    }
    const change = String(register.one(id).lifecycleChange);
    drill.doors = await this.measure(doors, from, holdMs);
    const times = drill.doors.map((one: Measured) => one.ms);
    drill.longestMs = times.indexOf(null) >= 0 ? null
      : Math.max(...times);
    drill.completedAt = new Date().toISOString();
    const back = await this.stored('agents.drill.restore', (): Json => {
      const good = this.restore(id, change, rows.all, credentials, by);
      drill.state = good ? 'restored' : 'not-restored';
      return this.record(id, drill) && good;
    }) === true;
    drill.state = back ? 'restored' : 'not-restored';
    this.deps.audit().audit({ action: 'agent.drill',
      outcome: back ? 'success' : 'failure',
      protocol: 'Management API', channel: 'https', actor: caller.name,
      target: id, errorCode: back ? '' : 'STS-AGENT-0727',
      summary: 'a shutdown drill was run on the agent: ' + drill.state,
      detail: { drill: drill.id, longestMs: drill.longestMs,
                doors: drill.doors, state: drill.state } });
    log.debug("Leaving AgentDrills.drill(). " + drill.state);
    return back ? { ok: true, message: drill.longestMs === null
      ? 'The drill was run, and a door still answered when it ended. ' +
        'The agent is as it was.'
      : 'The drill was run. Every door refused within ' + drill.longestMs +
        ' milliseconds, and the agent is as it was.',
    agent: register.viewOf(register.one(id)) }
      : this.refuse('STS-AGENT-0727', NOT_RESTORED);
  }

  /**
   * Gives back what the drill took.
   *
   * @param id - the agent
   * @param change - its last change, as the drill's suspension left it
   * @param rows - the delegations that were active
   * @param credentials - the credentials that were
   * @param caller - who runs the drill
   * @returns whether all of it was; when not, the agent is suspended
   */
  private restore(id: string, change: string, rows: Json[],
      credentials: Json[], caller: Json): boolean {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDrills.restore().");
    const register = this.deps.register();
    const engine = this.deps.delegations();
    const held = register.one(id);
    // Somebody else's suspension, or quarantine, is not the drill's to lift.
    let good = !!held && held.lifecycle === 'suspended' &&
      String(held.lifecycleChange) === change;
    const reason = 'shutdown drill';
    try {
      good = good && register.act('resume', { id: id, reason: reason },
                                  caller).ok === true;
      const resumed = good;
      const now = resumed ? register.viewOf(register.one(id)).credentials
        : [];
      credentials.forEach(function (one): void {
        const is = now.filter((each: Json) => each.id === one.id)[0];
        if (is && is.status === 'suspended') {
          good = register.act('activateCredential',
            { id: id, credential: one.id }, caller).ok === true && good;
        }
      });
      rows.forEach(function (row): void {
        const read = resumed ? engine.read(row.id) : null;
        const is = read && read.ok === true ? read.relationship : null;
        if (is && is.status === 'suspended') {
          good = register.resumeDelegation(row.id, { actor: caller.name,
            through: 'lifecycle' }).ok === true && good;
        }
      });
      if (resumed && !good) {
        register.stop(id, 'suspend', reason + ' could not restore it');
      }
    } catch (e) {
      log.error(codes.tag('STS-AGENT-0727') + 'agents: the agent ' + id +
        ' could not be restored after a drill: ' +
        ((e && (e as Error).message) || e));
      good = false;
      register.stop(id, 'suspend', reason + ' could not restore it');
    }
    log.debug("Leaving AgentDrills.restore(). " + good);
    return good;
  }
}

const shared = new AgentDrills();

/**
 * Shutdown drills (#3028).
 *
 * @namespace
 */
export = {
  AgentDrills: AgentDrills,
  CLAIM_MS: CLAIM_MS,
  run: (held: Json, form: Json, caller: Json): Promise<Json> =>
    shared.run(held, form, caller)
};
