// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_audit_trail.ts
//
// ---------------------------------------------------------------------------
// WHAT THIS SERVICE HOLDS ABOUT ONE AGENT OR ONE SESSION, AS A CHAIN SOMEBODY
// ELSE CAN CHECK (#3028, section 23).
//
// The record format is an individual draft's, revision 12 of
// draft-sharif-agent-audit-trail, so it is off unless
// `agents.auditTrailExport` is on, and the setting names the revision.
//
// THE SERVICE WRITES EVERY RECORD, NEVER THE AGENT: from its own decisions
// (`xacml/agent_explanations.ts`) and its own audit log. `recording_mode` is
// `independent` for that reason (the draft's section 5.2).
//
// THE CHAIN IS MADE WHEN IT IS EXPORTED, and the first record says so. It
// proves that nothing was changed, removed or put in another order after
// that. It does not prove that nothing had been removed before: the last
// record says how many decisions went before their time, and the audit log
// has a check of its own (`verifyIntegrity()`).
//
// A RECORD HOLDS IDENTIFIERS AND DIGESTS. A person is their subject, never
// their name. A resource, which may be an address with something in it, is a
// digest. The reason of a decision is read at `/admin-api/agent-decisions`
// by the decision's id.
//
// THE TRUST LEVEL CLAIMS NO MORE THAN THE FILE SHOWS. L2 asks for an
// authority a reader can check without the agent, so a record is L2 only
// when the delegation it names is recorded, and signed, earlier in the same
// file. Every other one is L1, and where the draft's default is higher
// `trust_assignment` says it was lowered (sections 3.1 and 5.3).
//
// EACH RECORD IS SIGNED with a key of the realm, which its JWK Set
// publishes: ML-DSA-65, with ES256 beside it, where the realm signs with
// both, otherwise with the one it has (section 6.2).
//
// NOTHING IS LEFT OUT WITHOUT SAYING. More than `RECORDS_MAX` events are
// refused and the caller names a shorter period.
//
// A library. It registers no route and keeps nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import stsCrypto = require('./crypto');
import errorCodes = require('./error_codes');
import signaturePolicy = require('./signature_policy');

type Json = any;

const REVISION = 'draft-sharif-agent-audit-trail-12';

/** The most events in one file. */
const RECORDS_MAX = 5000;

/** Records between two pauses. */
const AT_ONCE = 25;

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/** The audit actions that are about the realm or a host, not an agent. */
const NOT_ONE_AGENT = /^agent\.(host\.|decisions\.|accountability\.)/;

/** The draft's word for each outcome of the audit log. */
const OUTCOMES: Record<string, string> = Object.freeze({
  success: 'success', refused: 'denied', error: 'failure' });

const OFF = 'The export of an agent\'s audit trail is off in this realm.';
const ASK = 'Name one agent or one session, and a period from one instant ' +
  'to a later one.';
const MANY = 'There are more than ' + RECORDS_MAX + ' events. Name a ' +
  'shorter period with from and to.';
const FAILED = 'The audit trail could not be read or signed. Ask again.';

/** One thing that happened, before it is a record. */
interface Event {
  at: number;
  type: string;
  detail: Json;
  outcome: string;
  phase: string;
  /** Who it was done for or by, as a register names them. */
  principal: string;
  /** The realm that name is of, or '' for this one. */
  realm?: string;
  /** The delegation it stood on, or ''. */
  delegation: string;
}

interface Signer {
  alg: string;
  key: Json;
  kid: string;
}

interface TrailDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  on(): boolean;
  register(): Json;
  delegations(): Json;
  sessions(): Json;
  explanations(): Json;
  /** Every row of the audit log, newest first. */
  audit(): Promise<Json[]>;
  /** Who a name of a realm, a DN or an identifier is: `{ type, id }`. */
  who(name: string, realm?: string): Json;
  component(): string;
  signers(): Promise<Signer[]>;
  sign(signer: Signer, octets: Buffer): Promise<Buffer>;
  now(): number;
}

/**
 * Exports the audit trail of an agent or a session (#3028).
 */
class AgentAuditTrail {
  static readonly REVISION = REVISION;
  static readonly RECORDS_MAX = RECORDS_MAX;

  private readonly deps: TrailDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<TrailDeps>) {
    this.deps = Object.assign(AgentAuditTrail.defaultDeps(), deps || {});
  }

  /**
   * The registers, the audit log and the realm's keys.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): TrailDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      on: (): boolean =>
        require('./config').value('agents.auditTrailExport') === true,
      register: (): Json => require('./agents'),
      delegations: (): Json => require('./agent_delegations'),
      sessions: (): Json => require('./agent_sessions'),
      explanations: (): Json => require('../xacml/agent_explanations'),
      audit: async function (): Promise<Json[]> {
        const audit = require('./audit');
        await audit.fresh();
        return audit.list();
      },
      who: AgentAuditTrail.whoIs,
      component: (): string =>
        'urn:iya-sts:realm:' + String(require('./realms').currentId()),
      signers: AgentAuditTrail.realmSigners,
      sign: (signer: Signer, octets: Buffer): Promise<Buffer> =>
        stsCrypto.signOctetsAs(signer.alg, signer.key, octets),
      now: Date.now
    };
  }

  /**
   * The keys of the realm that sign a record: the first makes `signature`,
   * a second one `signature_classical`.
   *
   * @returns one or two signers
   * @throws when the realm signs with neither algorithm
   */
  static async realmSigners(): Promise<Signer[]> {
    helpers.log.debug("Entering AgentAuditTrail.realmSigners().");
    const out: Signer[] = [];
    for (const alg of ['ML-DSA-65', 'ES256']) {
      if (signaturePolicy.signCause('jose', alg) === null) {
        const held = await helpers.signingKeyForAsync(alg);
        const found = await helpers.ownPublicJwkForAsync(alg);
        out.push({ alg: alg, key: held.key,
                   kid: stsCrypto.jwkThumbprint(found.publicJwk) });
      }
    }
    if (!out.length) {
      throw new Error('the realm signs with neither ML-DSA-65 nor ES256');
    }
    helpers.log.debug("Leaving AgentAuditTrail.realmSigners(). " +
      out.length);
    return out;
  }

  /**
   * Who somebody is, without their name.
   *
   * A NAME IS READ IN THE REALM IT IS OF (#539): the row of an act says
   * `actorRealm` where its actor is not of this one, and their subject is
   * the one that realm knows them by. Where that realm is not here, or has
   * nobody of the name, the id is a digest, and says which.
   *
   * @param name - a username, a DN, or an identifier
   * @param realm - the realm the name is of; none is the ambient one
   * @returns `{ type, id }`: the draft's principal type, and a URI
   */
  static whoIs(name: string, realm?: string): Json {
    helpers.log.debug("Entering AgentAuditTrail.whoIs().");
    const realms = require('./realms');
    const text = String(name || '').trim();
    const from = String(realm || '');
    const elsewhere = from !== '' && from !== realms.currentId();
    const own = elsewhere ? realms.get(from) : null;
    const found = !elsewhere ? AgentAuditTrail.subjectOf(text)
      : own ? realms.run(own, () => AgentAuditTrail.subjectOf(text)) : null;
    // Somebody the directory no longer has, or a job of this service.
    const out = found || { type: 'service', id: 'urn:iya-sts:actor:' +
      (elsewhere && !own ? 'unknown-realm:' : '') + 'sha256:' +
      stsCrypto.sha256Hex(Buffer.from((elsewhere ? from + '/' : '') +
        text.toLowerCase(), 'utf8')) };
    helpers.log.debug("Leaving AgentAuditTrail.whoIs(). " + out.type);
    return out;
  }

  // The subject the ambient realm knows a name by, or null for nobody.
  private static subjectOf(text: string): Json {
    helpers.log.debug("Entering AgentAuditTrail.subjectOf().");
    const party = require('./agent_delegations').AgentDelegations.party(text);
    const agent = party && /^agent:/.test(String(party.identity));
    let id = /^urn:/i.test(text) ? text.toLowerCase() : '';
    if (!id && text) {
      const directory = require('../ldap/ldap_server');
      const uuid = text.indexOf('=') > 0
        ? String(directory.resourceIdOfDn(text)).toLowerCase() : '';
      id = UUID.test(uuid) ? 'urn:uuid:' + uuid
        : text.indexOf('=') > 0 ? ''
          : String(helpers.subjectForName(text) || '');
    }
    const out = /^urn:/i.test(id)
      ? { type: agent ? 'agent' : 'human', id: id } : null;
    helpers.log.debug("Leaving AgentAuditTrail.subjectOf(). " + !!out);
    return out;
  }

  private refuse(code: string, sentence: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentAuditTrail.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.debug("Leaving AgentAuditTrail.refuse().");
    return out;
  }

  private static hash(value: unknown): string {
    helpers.log.debug("Entering AgentAuditTrail.hash().");
    helpers.log.debug("Leaving AgentAuditTrail.hash().");
    return stsCrypto.sha256Hex(Buffer.from(
      stsCrypto.jcsCanonicalJson(value), 'utf8'));
  }

  private static bare(id: unknown): string {
    helpers.log.debug("Entering AgentAuditTrail.bare().");
    helpers.log.debug("Leaving AgentAuditTrail.bare().");
    return String(id || '').trim().toLowerCase().replace(/^urn:uuid:/, '');
  }

  // One decision of the policy, as an event.
  private ofDecision(row: Json): Event {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.ofDecision().");
    const detail: Json = { decision_type: 'authorize',
      decision_id: row.id, operation: String(row.operation || ''),
      policy_ref: (row.policyId || 'none') + '#' +
        (row.policyDigest || 'none') };
    if (row.resource) {
      detail.resource_hash = AgentAuditTrail.hash(row.resource);
    }
    if (row.sessionId) {
      detail.execution_session = AgentAuditTrail.bare(row.sessionId);
    }
    if (row.relationshipId) {
      detail.delegation_id = AgentAuditTrail.bare(row.relationshipId);
    }
    log.debug("Leaving AgentAuditTrail.ofDecision().");
    return { at: row.at, type: 'decision', detail: detail,
      outcome: row.outcome === 'permit' ? 'success'
        : row.outcome === 'error' ? 'failure' : 'denied',
      phase: 'pre_execution', principal: row.delegator || row.principal,
      delegation: AgentAuditTrail.bare(row.relationshipId) };
  }

  // One row of the audit log, as an event.
  private ofAudit(row: Json, agentId: string): Event {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.ofAudit(). " + row.action);
    const detail = row.detail || {};
    const action = String(row.action);
    const delegation = AgentAuditTrail.bare(action.indexOf('delegation.')
      === 0 || action === 'agent.delegation.cascaded' ? row.target
      : detail.relationshipId || detail.delegationId);
    const session = AgentAuditTrail.bare(action.indexOf('agent.session.') ===
      0 ? row.target : detail.sessionId);
    const said: Json = { service_event: action,
      event_id: AgentAuditTrail.hash([row.origin || '', row.seq || 0,
                                      row.at]) };
    if (session) {
      said.execution_session = session;
    }
    if (delegation) {
      said.delegation_id = delegation;
    }
    let type = 'lifecycle';
    let phase = 'post_execution';
    let outcome = OUTCOMES[String(row.outcome)] || 'failure';
    if (action.indexOf('delegation.') === 0 && outcome === 'success') {
      type = 'delegation';
      said.delegate_agent_id = 'urn:uuid:' + (AgentAuditTrail.bare(
        detail.delegate) || agentId);
      said.delegate_trust_level = 'L2';
      said.task_description_hash = AgentAuditTrail.hash(detail);
    } else if (action === 'agent.approval.requested' ||
               action === 'agent.approval.escalated') {
      type = 'escalation';
      phase = 'pre_execution';
      outcome = outcome === 'success' ? 'escalated' : outcome;
      said.escalation_reason = 'policy_requires_human';
      said.escalation_target = String(detail.asked || '').split(', ')
        .filter(Boolean).map((one) => this.deps.who(one).id).join(' ') ||
        'none';
    } else if (/^agent\.(approval|standing)\./.test(action)) {
      type = 'decision';
      phase = 'pre_execution';
      said.decision_type = action.slice('agent.'.length);
    } else {
      const to = String(detail.to || '');
      said.event = action === 'agent.paused' || (action ===
        'agent.lifecycle' && /^(suspended|quarantined)$/.test(to)) ? 'pause'
        : action === 'agent.lifecycle' && detail.from === 'suspended' &&
          /^(active|restricted)$/.test(to) ? 'resume'
          : action === 'agent.credential' ? 'key_rotation'
            : 'configuration_change';
      if (action === 'agent.lifecycle') {
        said.previous_state = String(detail.from || 'none');
        said.new_state = to;
      }
    }
    log.debug("Leaving AgentAuditTrail.ofAudit(). " + type);
    return { at: Number(row.at), type: type, detail: said, outcome: outcome,
      phase: phase, principal: String(row.actor || ''),
      realm: String(detail.actorRealm || ''), delegation: delegation };
  }

  // What is asked for: the agent, and the session where it is one's.
  private subject(query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.subject().");
    const agent = AgentAuditTrail.bare(query && query.agent);
    const session = AgentAuditTrail.bare(query && query.session);
    const at = (name: string, none: number): number =>
      query && query[name] ? Date.parse(String(query[name])) : none;
    const from = at('from', 0);
    const to = at('to', Infinity);
    if (!agent === !session || !(from < to)) {
      log.debug("Leaving AgentAuditTrail.subject(). The query.");
      return this.refuse('STS-AGENT-0736', ASK);
    }
    let opened: Json = null;
    if (session) {
      const held = this.deps.sessions().get(session);
      if (!held || held.ok !== true) {
        log.debug("Leaving AgentAuditTrail.subject(). No session.");
        return held;
      }
      opened = held.session;
    }
    const id = agent || AgentAuditTrail.bare(opened.agentId);
    const register = this.deps.register();
    const held = register.one(id);
    if (!held) {
      log.debug("Leaving AgentAuditTrail.subject(). No agent.");
      return register.missing();
    }
    log.debug("Leaving AgentAuditTrail.subject().");
    return { ok: true, agent: held, session: opened, sessionId: session,
             from: from, to: to };
  }

  // Everything held about the subject in the period, oldest first.
  private async events(asked: Json): Promise<Event[]> {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.events().");
    const agentId = AgentAuditTrail.bare(asked.agent.identifier);
    const about = new Set<string>();
    if (asked.session) {
      about.add(asked.sessionId);
      about.add(AgentAuditTrail.bare(asked.session.delegationId));
    } else {
      about.add(agentId);
      const engine = this.deps.delegations();
      ['delegatorsOf', 'delegatesOf'].forEach((name): void => {
        const found = engine[name]('urn:uuid:' + agentId);
        if (!found || found.ok !== true) {
          throw new Error('the delegations of the agent could not be read');
        }
        found.relationships.forEach((row: Json) =>
          about.add(AgentAuditTrail.bare(row.id)));
      });
    }
    about.delete('');
    const within = (at: number): boolean => at >= asked.from && at < asked.to;
    const out: Event[] = this.deps.explanations().rowsOf(
      asked.session ? 'session' : 'agent', asked.sessionId || agentId)
      .filter((row: Json) => within(row.at))
      .map((row: Json) => this.ofDecision(row));
    // The log is one bounded list of the realm, read once for an export an
    // administrator asked for.
    (await this.deps.audit()).slice().reverse().forEach((row: Json): void => {
      const action = String(row.action || '');
      if (!/^(agent|delegation)\./.test(action) ||
          NOT_ONE_AGENT.test(action) || !within(Number(row.at))) {
        return;
      }
      const detail = row.detail || {};
      if ([row.target, detail.agentId, detail.delegationId,
        detail.relationshipId, detail.sessionId].some((one) =>
        about.has(AgentAuditTrail.bare(one)))) {
        out.push(this.ofAudit(row, agentId));
      }
    });
    out.sort((a, b) => a.at - b.at);
    log.debug("Leaving AgentAuditTrail.events(). " + out.length);
    return out;
  }

  // Who the record names, on what authority, and at which level.
  private authority(event: Event, granted: Map<string, string>,
      known: Map<string, Json>, component: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.authority().");
    const named = String(event.realm || '') + '/' + event.principal;
    const who = known.get(named) ||
      this.deps.who(event.principal, event.realm);
    known.set(named, who);
    const record = granted.get(event.delegation) || '';
    const high = !!record;
    const out: Json = {
      principal: { principal_type: who.type, principal_id: who.id,
        authority_ref: record || (event.delegation
          ? 'urn:uuid:' + event.delegation : null) },
      trust_level: high ? 'L2' : 'L1' };
    if (!high && (event.type === 'decision' || event.type === 'delegation')) {
      out.trust_assignment = { classifier_id: component,
        policy_version: REVISION, downgraded: true };
    }
    log.debug("Leaving AgentAuditTrail.authority(). " + out.trust_level);
    return out;
  }

  // The record with its signature or its two.
  private async signed(record: Json, signers: Signer[]): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.signed().");
    const out = Object.assign({}, record, { sig_alg: signers[0].alg,
      signer_kid: signers[0].kid },
    signers[1] ? { signer_kid_classical: signers[1].kid } : {});
    const canonical = Buffer.from(stsCrypto.jcsCanonicalJson(out), 'utf8');
    // ES256 hashes what it is given, so it is given the canonical bytes.
    // ML-DSA-65 signs the 32 octets of their digest.
    const digest = Buffer.from(stsCrypto.sha256Hex(canonical), 'hex');
    const made: string[] = [];
    for (const one of signers) {
      made.push((await this.deps.sign(one, one.alg === 'ES256' ? canonical
        : digest)).toString('base64url'));
    }
    out.signature = made[0];
    if (made[1]) {
      out.signature_classical = made[1];
    }
    log.debug("Leaving AgentAuditTrail.signed().");
    return out;
  }

  // The chain, first record to last.
  private async chain(asked: Json, events: Event[]): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.chain().");
    const now = this.deps.now();
    const component = this.deps.component();
    const signers = await this.deps.signers();
    const agentId = AgentAuditTrail.bare(asked.agent.identifier);
    const sessionId = asked.sessionId || String(stsCrypto.randomUuid());
    const known = new Map<string, Json>();
    const granted = new Map<string, string>();
    const hashes: Buffer[] = [];
    const out: Json[] = [];
    const add = async (event: Event): Promise<void> => {
      const last = out[out.length - 1];
      const prev = last ? AgentAuditTrail.hash(last) : null;
      if (prev) {
        hashes.push(Buffer.from(prev, 'hex'));
      }
      if (event.detail.event === 'session_end') {
        event.detail.session_hash = stsCrypto.sha256Hex(
          Buffer.concat(hashes));
      }
      const id = String(stsCrypto.randomUuid());
      out.push(await this.signed(Object.assign({ record_id: id,
        timestamp: new Date(event.at).toISOString(),
        agent_id: 'urn:uuid:' + agentId, agent_version: '0.0.0',
        session_id: sessionId, action_type: event.type,
        action_detail: event.detail, outcome: event.outcome,
        record_phase: event.phase, sequence_number: out.length,
        parent_record_id: last ? last.record_id : null, prev_hash: prev,
        recording_component: component,
        nonce: stsCrypto.randomBytes(16).toString('hex') },
      this.authority(event, granted, known, component)), signers));
      if (event.type === 'delegation') {
        granted.set(event.delegation, id);
      }
      if (out.length % AT_ONCE === 0) {
        await new Promise((resolve) => setImmediate(resolve));
      }
    };
    const answers = asked.agent.owner || asked.agent.sponsor || '';
    const first = asked.session ? Date.parse(asked.session.openedAt)
      : Date.parse(asked.agent.createdAt || '');
    const began = Math.min(events.length ? events[0].at : now,
      Number.isFinite(first) && first >= asked.from ? first : now);
    const plain = { type: 'lifecycle', outcome: 'success', delegation: '',
                    principal: answers };
    await add(Object.assign({}, plain, { at: began, phase: 'concurrent',
      detail: { event: 'session_start', trigger: 'manual',
        format: REVISION, recording_mode: 'independent',
        recording_component_id: component,
        // The version of the agent's software is not known here.
        agent_version_known: false,
        chained_at_export: new Date(now).toISOString() } }));
    for (const event of events) {
      await add(event);
    }
    const kept = this.deps.explanations().retention();
    await add(Object.assign({}, plain, { at: now, phase: 'post_execution',
      detail: { event: 'session_end', trigger: 'manual', session_hash: '',
        record_count: out.length + 1, duration_ms: now - began,
        // Of the realm: whose they were is gone with them.
        realm_decisions_removed_early: kept.droppedEarly } }));
    log.debug("Leaving AgentAuditTrail.chain(). " + out.length);
    return out;
  }

  /**
   * The audit trail of one agent or one session.
   *
   * @param query - `agent` or `session`, and `from` and `to`
   * @returns `{ ok, records, name }`, or the refusal
   */
  async export(query: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentAuditTrail.export().");
    if (!this.deps.on()) {
      log.debug("Leaving AgentAuditTrail.export(). Off.");
      return this.refuse('STS-AGENT-0735', OFF);
    }
    let out: Json;
    try {
      const asked = this.subject(query);
      if (!asked || asked.ok !== true) {
        log.debug("Leaving AgentAuditTrail.export(). Refused.");
        return asked;
      }
      const events = await this.events(asked);
      out = events.length > RECORDS_MAX
        ? this.refuse('STS-AGENT-0736', MANY)
        : { ok: true, records: await this.chain(asked, events),
            name: asked.sessionId || AgentAuditTrail.bare(
              asked.agent.identifier) };
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0737') + 'agents: the audit ' +
        'trail of an agent was not exported: ' +
        ((e && (e as Error).message) || e));
      out = this.refuse('STS-AGENT-0737', FAILED);
    }
    log.debug("Leaving AgentAuditTrail.export(). " + out.ok);
    return out;
  }

  /**
   * The records as the draft's primary format: JSON Lines, each line in the
   * canonical form its digest was made of (sections 10.1 and 10.4).
   *
   * @param records - the chain
   * @returns the text
   */
  static lines(records: Json[]): string {
    helpers.log.debug("Entering AgentAuditTrail.lines().");
    helpers.log.debug("Leaving AgentAuditTrail.lines().");
    return records.map((one) => stsCrypto.jcsCanonicalJson(one) + '\n')
      .join('');
  }
}

const shared = new AgentAuditTrail();

/**
 * The audit trail of an agent or a session, for another party (#3028).
 *
 * @namespace
 */
export = {
  AgentAuditTrail: AgentAuditTrail,
  lines: AgentAuditTrail.lines,
  export: (query: Json): Promise<Json> => shared.export(query)
};
