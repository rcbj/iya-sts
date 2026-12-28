// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_mail.ts
//
// ---------------------------------------------------------------------------
// THE WORKLOAD-EVIDENCE LINK (#3028, section 18).
//
// Another way to record what `attestWorkload` records: a person who owns or
// operates an agent, or administers the realm, is mailed a link, signs in as
// themselves, and submits their own evidence text. The text is hashed by the
// register (`agents.act('attestWorkload')`), so the link and the
// administrative act store the same record under the same rules, and neither
// keeps the text.
//
//   offer()  chooses nobody's text. A digest, a text and an address on the
//            request are refused. The token is random, is mailed, and is
//            kept as its SHA-256 alone, so nobody can read it back.
//   look()   what the page draws. It spends nothing, because a mail scanner
//            opens links.
//   submit() asks the register whether it would take the evidence BEFORE it
//            spends the link, so a mistyped expiry does not cost a new one,
//            and then spends it with `cluster_claims.claim()`: two processes
//            cannot both follow one link. The claim comes before the record.
//            If the record then fails, the link is spent and nothing is
//            stored, which is the side to fail on.
//
// THE LINK IS NOT A SIGN-IN. The person comes from the caller's own token
// and has to be the one it was mailed to.
//
// WHAT THE PERSON IS TO THE AGENT IS READ AT EVERY STEP, never from the
// request and never from the row: somebody who stopped being an operator
// after the mail went out cannot use it. A register or a roster that cannot
// be read throws, and both doors answer that with a refusal.
//
// The lifetime is this module's, fifteen minutes on its own clock. The rows
// are shared by every process (`common/agent_store.ts`). At CAP, expired
// ones go first.
//
// A library. It registers no route. The doors are
// `mgmt-api/agent_evidence_api.ts` (the offer) and
// `portal/portal_agent_evidence.ts` (the person's).
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import realms = require('./realms');
import AgentStore = require('./agent_store');
import claims = require('../cluster/cluster_claims');

type Json = any;

const log = bunyan.createLogger({ name: 'sts-agent-evidence-mail' });
config.registerLogger(log);

const NAME_AGENT = 'Name the agent.';
const NAME_ADDRESSEE = 'Name the person the link is for.';
const NO_PERSON = 'No such user.';
const ADDRESS = 'The address is not taken from the request.';
const NOT_OWN = 'The evidence is what the person submits. It is not taken ' +
  'from the offer.';
const FULL = 'The list of workload-evidence links is full.';
const NOT_MAILED = 'The workload-evidence link could not be mailed.';
const NAME_TOKEN = 'Name the link.';
const UNKNOWN = 'No such workload-evidence link.';
const EXPIRED = 'That workload-evidence link has expired.';
const NO_LONGER = 'You are no longer the agent\'s owner, an operator, or ' +
  'an administrator.';
const SPENT = 'That workload-evidence link was already used.';
const UNCONFIRMED = 'The workload-evidence link could not be ' +
  'confirmed unused.';

const ADDRESS_KEYS = ['address', 'email', 'to', 'mail', 'recipient',
  'mailto'];

// What the person says, which nobody may say for them.
const EVIDENCE_KEYS = ['digest', 'text', 'attestation'];

type MailValue = string | { i18n: string,
  params?: { [key: string]: string } };

interface Refusal {
  ok: false;
  errors: string[];
}

interface EvidenceLink {
  offerId: string;
  tokenHash: string;
  agentId: string;
  addresseeDn: string;
  /** What the message called them. A decision reads the register. */
  addresseeRole: string;
  realm: string;
  expiresAt: number;
  spent: boolean;
}

interface MailRequest {
  username: string;
  template: string;
  values?: { [key: string]: MailValue };
  links?: { [key: string]: string };
  via?: string;
  actor?: string;
}

interface Claimed {
  ok?: boolean;
  reason?: string;
  handle?: Json;
}

interface EvidenceDeps {
  log: { debug(message: string): void; warn(message: string): void };
  errorCodes: {
    mark(target: object, code: string): object;
    codeOf(target: object): string;
    tag(code: string): string;
  };
  crypto: {
    digest(algorithm: string, data: string, encoding: string): string;
    randomToken(bits: number): string;
  };
  claims: {
    claim(opts: { scope: string, value: string, ttlMs: number,
                  realm: string }): Promise<Claimed>;
    release(handle: Json): Promise<unknown>;
  };
  // Whether a caller may have a link sent, or use one, is the
  // access-control policy's.
  administration(): Json;
  now(): number;
  realm(): string;
  cap: number;
  links: AgentStore<EvidenceLink>;
  mail: { send(req: MailRequest): { ok?: boolean } };
  // The register, whose person each DN is, and the realm's administrators.
  // Each is required when it is first asked.
  agents(): Json;
  ownership(): Json;
  roster(): Json;
  audit(): Json;
}

const LINK_ROWS = {
  persist: 'agents.evidence',
  // The offer id is random and never reused.
  tombstone: true,
  indexBy: function (row: EvidenceLink): string[] {
    return ['token:' + row.tokenHash, AgentStore.hourOf(row.expiresAt)];
  },
  // A link only moves forward, to spent.
  mergeRow: function (mine: EvidenceLink, theirs: EvidenceLink):
      EvidenceLink {
    log.debug("Entering mergeLink().");
    log.debug("Leaving mergeLink().");
    return Object.assign({}, mine, { spent: mine.spent || theirs.spent });
  },
  expiresAt: function (row: EvidenceLink): number {
    return row.expiresAt;
  }
};

// How far back a full store looks for expired links. The store itself drops
// them within the hour (`expiresAt`).
const KEPT_MS = 30 * 24 * 60 * 60 * 1000;

const sharedLinks = AgentStore.shared<EvidenceLink>(LINK_ROWS);

/**
 * The emailed workload-evidence link (#3028).
 *
 * Every instance reads the links all processes share, unless a test gives
 * it a store of its own.
 */
class AgentEvidenceMail {
  /** How long a link stays usable, set here and not by the caller. */
  static readonly LIFETIME_MS = 15 * 60 * 1000;

  /** How many rows the list holds. Expired rows are dropped first. */
  static readonly CAP = 10000;

  /** The claim scope. The value is the hash of the token. */
  static readonly CLAIM_SCOPE = 'agent-evidence';

  /** The store's options, for a test that merges two rows. */
  static readonly LINK_ROWS = LINK_ROWS;

  /** The message. The subject does not carry the token. */
  static readonly LINK_TEMPLATE = 'agent-evidence-link';

  /**
   * The portal page mail turns into a link on this service's pinned
   * origin. Not a request Host and not a caller URL.
   */
  static readonly SUBMIT_PATH = '/portal/agent-evidence';

  static readonly DN_MAX = 2048;

  static readonly AGENT_MAX = 128;

  /** Longer than any token this module mints. */
  static readonly TOKEN_MAX = 512;

  static readonly CODE_AGENT = 'STS-AGENT-0260';
  static readonly CODE_ADDRESSEE = 'STS-AGENT-0262';
  static readonly CODE_ADDRESS = 'STS-AGENT-0264';
  static readonly CODE_FULL = 'STS-AGENT-0265';
  static readonly CODE_TOKEN = 'STS-AGENT-0267';
  static readonly CODE_UNKNOWN = 'STS-AGENT-0268';
  static readonly CODE_EXPIRED = 'STS-AGENT-0269';
  static readonly CODE_SPENT = 'STS-AGENT-0272';
  static readonly CODE_UNCONFIRMED = 'STS-AGENT-0273';

  /** The relay refused the message, or send() threw. */
  static readonly CODE_MAIL = 'STS-AGENT-0300';

  static readonly CODE_PERSON = 'STS-AGENT-0312';

  /** The offer carried evidence. */
  static readonly CODE_NOT_OWN = 'STS-AGENT-0530';

  /** The addressee stopped being anything to the agent. */
  static readonly CODE_NO_LONGER = 'STS-AGENT-0532';

  private readonly deps: EvidenceDeps;

  /**
   * @param deps - what a test replaces; the rest is this module's own
   */
  constructor(deps?: Partial<EvidenceDeps>) {
    const resolved = Object.assign(AgentEvidenceMail.defaultDeps(),
      deps || {});
    this.deps = resolved;
    resolved.log.debug("Entering AgentEvidenceMail.constructor().");
    resolved.log.debug("Leaving AgentEvidenceMail.constructor().");
  }

  /**
   * The dependencies of the instance this module exports.
   *
   * @returns the real registers, claim store, clock, and hash
   */
  static defaultDeps(): EvidenceDeps {
    log.debug("Entering AgentEvidenceMail.defaultDeps().");
    log.debug("Leaving AgentEvidenceMail.defaultDeps().");
    return {
      log: log,
      errorCodes: errorCodes,
      crypto: stsCrypto,
      claims: claims,
      now: (): number => Date.now(),
      realm: (): string => String(realms.currentId()),
      cap: AgentEvidenceMail.CAP,
      links: sharedLinks,
      mail: { send: AgentEvidenceMail.sendLink },
      administration: (): Json => require('./agent_administration'),
      agents: (): Json => require('./agents'),
      ownership: (): Json => require('./ownership'),
      roster: (): Json => require('../admin-ui/admin_rbac'),
      audit: (): Json => require('./audit')
    };
  }

  /**
   * Links no other instance sees, for a test.
   *
   * @returns the store
   */
  static localStore(): AgentStore<EvidenceLink> {
    log.debug("Entering AgentEvidenceMail.localStore().");
    log.debug("Leaving AgentEvidenceMail.localStore().");
    return AgentStore.local<EvidenceLink>(LINK_ROWS);
  }

  /**
   * Mails one link. The token is not in the result and not on the row.
   *
   * @param input - `agentId` and `addresseeDn`, a username or a DN
   * @param caller - who offers it, as `agent_administration.ts` describes
   *   them; a name is a caller inside this service
   * @returns the offer id and the expiry, or one sentence
   */
  offer(input: unknown, caller: Json = ''):
      { ok: true, offerId: string, expiresAt: number } | Refusal {
    const { log: logger, crypto, links } = this.deps;
    logger.debug("Entering AgentEvidenceMail.offer().");
    const record = this.recordOf(input);
    const named = this.offerRefusal(record);
    if (named) {
      logger.debug("Leaving AgentEvidenceMail.offer(). The request.");
      return named;
    }
    const subject = this.deps.agents().evidenceSubject(
      this.trimmed(record.agentId, AgentEvidenceMail.AGENT_MAX));
    if (!subject || subject.ok !== true) {
      logger.debug("Leaving AgentEvidenceMail.offer(). The agent.");
      return subject;
    }
    const found = this.deps.agents().person(
      this.trimmed(record.addresseeDn, AgentEvidenceMail.DN_MAX));
    if (!found || found.kind !== 'person' || !found.dn) {
      logger.debug("Leaving AgentEvidenceMail.offer(). Nobody.");
      return this.refuse(AgentEvidenceMail.CODE_PERSON, NO_PERSON);
    }
    const role = this.roleOf(found.dn, subject.agent);
    const asks = this.callerOf(caller);
    const barred = this.barred(asks, subject.agent, 'offer', ['address'],
      { addressee: role ? [role] : [] });
    if (barred) {
      logger.debug("Leaving AgentEvidenceMail.offer(). Not permitted.");
      return barred;
    }
    if (!this.roomForAnother()) {
      logger.debug("Leaving AgentEvidenceMail.offer(). Full.");
      return this.refuse(AgentEvidenceMail.CODE_FULL, FULL);
    }
    const token = crypto.randomToken(256);
    const row: EvidenceLink = {
      offerId: crypto.randomToken(256),
      tokenHash: this.hashToken(token),
      agentId: subject.agent,
      addresseeDn: found.dn,
      addresseeRole: role,
      realm: this.deps.realm(),
      expiresAt: this.deps.now() + AgentEvidenceMail.LIFETIME_MS,
      spent: false
    };
    links.put(row.offerId, row);
    // The row is stored first, so the link works when it arrives. One that
    // was not queued is dropped again.
    const unsent = this.deliver(row, token);
    if (unsent) {
      links.remove(row.offerId);
      logger.debug("Leaving AgentEvidenceMail.offer(). Not mailed.");
      return unsent;
    }
    this.recordOffer(row, asks.name);
    logger.debug("Leaving AgentEvidenceMail.offer().");
    return { ok: true, offerId: row.offerId, expiresAt: row.expiresAt };
  }

  /**
   * What the link is for, to the person it was sent to. Nothing is spent.
   *
   * @param input - `token`, and `caller` as the door described them
   * @returns the agent and the SPIFFE credentials it may name, or one
   *   sentence
   */
  look(input: unknown): Json {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.look().");
    const opened = this.open(this.recordOf(input), 'read');
    if (opened.ok !== true) {
      logger.debug("Leaving AgentEvidenceMail.look(). Refused.");
      return opened;
    }
    logger.debug("Leaving AgentEvidenceMail.look().");
    return { ok: true, agent: opened.subject.agent,
             name: opened.subject.name, role: opened.role,
             credentials: opened.subject.credentials,
             expiresAt: opened.row.expiresAt };
  }

  /**
   * Records the person's evidence and spends the link.
   *
   * @param input - `token`, `credential`, `text` and `expiresAt` from the
   *   person, and `caller` as the door described them
   * @returns the register's answer, or one sentence
   */
  async submit(input: unknown): Promise<Json> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.submit().");
    const record = this.recordOf(input);
    const opened = this.open(record, 'submit');
    if (opened.ok !== true) {
      logger.debug("Leaving AgentEvidenceMail.submit(). Refused.");
      return opened;
    }
    const row: EvidenceLink = opened.row;
    const register = this.deps.agents();
    const form = { id: row.agentId, credential: record.credential,
                   attestation: record.text, expiresAt: record.expiresAt };
    const stopped = register.evidenceRefusal(form);
    if (stopped) {
      logger.debug("Leaving AgentEvidenceMail.submit(). The evidence.");
      return stopped;
    }
    const claimed = await this.claim(row);
    if (claimed.ok !== true) {
      logger.debug("Leaving AgentEvidenceMail.submit(). Not claimed.");
      return claimed;
    }
    // The person, the agent and the link can change while the claim is asked
    // for. What is true now is what the evidence is recorded on.
    let changed: Json = null;
    try {
      const who: Json = record.caller;
      const again = this.open(Object.assign({}, record, {
        caller: who && typeof who.again === 'function' ? who.again() : who
      }), 'submit');
      changed = again.ok === true ? register.evidenceRefusal(form) : again;
    } catch (e) {
      logger.debug("Caught in AgentEvidenceMail.submit(): " +
        ((e && (e as Error).message) || e));
      await this.deps.claims.release(claimed.handle);
      logger.debug("Leaving AgentEvidenceMail.submit(). Unreadable.");
      throw e;
    }
    if (changed) {
      await this.deps.claims.release(claimed.handle);
      logger.debug("Leaving AgentEvidenceMail.submit(). Changed meanwhile.");
      return changed;
    }
    this.spent(row);
    const done = await register.act('attestWorkload', form,
      { name: opened.name, kind: 'person' });
    logger.debug("Leaving AgentEvidenceMail.submit(). " +
      !!(done && done.ok === true));
    return done;
  }

  /**
   * The row that was stored. It has the hash and not the token.
   *
   * @param offerId - from offer()
   * @returns the row, or null
   */
  stored(offerId: string): EvidenceLink | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.stored().");
    logger.debug("Leaving AgentEvidenceMail.stored().");
    return this.deps.links.get(String(offerId || ''));
  }

  /**
   * What a person is to an agent now: its owner or in the group that owns
   * it, one of its operators, or an administrator of this realm.
   *
   * @param dn - the person's DN
   * @param agentId - the agent
   * @returns `owner`, `operator`, `administrator`, or ''
   */
  roleOf(dn: string, agentId: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.roleOf().");
    const username = this.usernameOf(dn);
    const view = username ? this.deps.agents().list({ agent: agentId }) :
      null;
    const agent = view && view.kind === 'one' ? view.agent : null;
    let role = '';
    if (agent) {
      const ownership = this.deps.ownership();
      const keys: string[] = ownership.identityOf(username).keys;
      const holds = function (value: unknown): boolean {
        return !!value && keys.indexOf(ownership.dnKey(value)) >= 0;
      };
      if (holds(agent.owner)) {
        role = 'owner';
      } else if ((agent.operators || []).some(holds)) {
        role = 'operator';
      } else {
        const held = this.deps.roster().rolesOf(username);
        // `open` is development's unclaimed console, which gives every
        // signed-in person every role. That is not an administrator.
        role = held && held.write === true && held.open !== true ?
          'administrator' : '';
      }
    }
    logger.debug("Leaving AgentEvidenceMail.roleOf(). " + role);
    return role;
  }

  /**
   * Why an offer's own fields refuse it, or null.
   *
   * @param record - the request
   * @returns the refusal, or null
   */
  private offerRefusal(record: Record<string, unknown>): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.offerRefusal().");
    // Present is refused whether or not it is empty: neither is a field
    // of an offer.
    const has = (key: string): boolean =>
      Object.prototype.hasOwnProperty.call(record, key);
    let out: Refusal | null = null;
    if (ADDRESS_KEYS.some(has)) {
      out = this.refuse(AgentEvidenceMail.CODE_ADDRESS, ADDRESS);
    } else if (EVIDENCE_KEYS.some(has)) {
      out = this.refuse(AgentEvidenceMail.CODE_NOT_OWN, NOT_OWN);
    } else if (!this.trimmed(record.agentId, AgentEvidenceMail.AGENT_MAX)) {
      out = this.refuse(AgentEvidenceMail.CODE_AGENT, NAME_AGENT);
    } else if (!this.trimmed(record.addresseeDn,
        AgentEvidenceMail.DN_MAX)) {
      out = this.refuse(AgentEvidenceMail.CODE_ADDRESSEE, NAME_ADDRESSEE);
    }
    logger.debug("Leaving AgentEvidenceMail.offerRefusal(). " + !!out);
    return out;
  }

  /**
   * The link a token opens, for the person presenting it.
   *
   * @param record - `token` and `caller`
   * @param act - `read`, or `submit`
   * @returns `{ ok, row, role, subject, name }`, or the refusal
   */
  private open(record: Record<string, unknown>, act: string): Json {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.open().");
    const token = typeof record.token === 'string' ? record.token : '';
    let out: Json = null;
    if (!token) {
      out = this.refuse(AgentEvidenceMail.CODE_TOKEN, NAME_TOKEN);
    }
    const row = out ? null : this.byToken(token);
    if (!out && !row) {
      out = this.refuse(AgentEvidenceMail.CODE_UNKNOWN, UNKNOWN);
    } else if (!out && row.expiresAt <= this.deps.now()) {
      out = this.refuse(AgentEvidenceMail.CODE_EXPIRED, EXPIRED);
    }
    if (out) {
      logger.debug("Leaving AgentEvidenceMail.open(). Refused.");
      return out;
    }
    // Whether the caller is the person it was sent to (`offer()` takes no
    // group), and whether that person is still anything to the agent, are
    // one question.
    const role = this.roleOf(row.addresseeDn, row.agentId);
    const caller = this.callerOf(record.caller, 'none');
    const barred = this.barred(caller, row.agentId, act,
      ['answer-link', 'address'], {
        addressee: role ? [role] : [],
        relations: this.deps.administration().relations(caller,
          { addressee: [row.addresseeDn] }),
        codes: { addressee: [AgentEvidenceMail.CODE_NO_LONGER, NO_LONGER] }
      });
    if (barred) {
      logger.debug("Leaving AgentEvidenceMail.open(). Not permitted.");
      return barred;
    }
    if (row.spent) {
      logger.debug("Leaving AgentEvidenceMail.open(). Spent.");
      return this.refuse(AgentEvidenceMail.CODE_SPENT, SPENT);
    }
    const subject = this.deps.agents().evidenceSubject(row.agentId);
    logger.debug("Leaving AgentEvidenceMail.open().");
    return subject && subject.ok === true ?
      { ok: true, row: row, role: role, subject: subject,
        name: caller.name } : subject;
  }

  /**
   * Who asks, as the access-control policy is asked about them.
   *
   * @param given - the caller a door described, or a name
   * @param standing - the standing of anything else
   * @returns the caller
   */
  private callerOf(given: Json, standing: string = 'internal'): Json {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.callerOf().");
    const out = given && Array.isArray(given.standing) ? given :
      this.deps.administration().describe({ standing: [standing],
        // This service's own act, in the realm it runs in.
        realm: require('./realms').currentId(),
        name: typeof given === 'string' ? given : '', kind: 'person' });
    logger.debug("Leaving AgentEvidenceMail.callerOf().");
    return out;
  }

  /**
   * Asks the access-control policy about one act on an agent's evidence.
   *
   * @param caller - who asks
   * @param agentId - the agent
   * @param act - the act
   * @param aspects - what of it is judged
   * @param more - the addressee's words, and relations and codes
   * @returns the refusal, or null
   */
  private barred(caller: Json, agentId: string, act: string,
      aspects: string[], more: Json): Refusal | null {
    const { log: logger, errorCodes: codes } = this.deps;
    logger.debug("Entering AgentEvidenceMail.barred(). " + act);
    const administration = this.deps.administration();
    const held = administration.objectFacts(caller, 'agent', agentId);
    const refused = administration.decide({ kind: 'agent-evidence',
      id: agentId, act: act, aspect: aspects, caller: caller, ...more,
      state: held.state,
      relations: held.relations.concat(more.relations || []) });
    if (refused) {
      // error-code: none — the policy's refusal, whose code is on it
      logger.warn(codes.tag(codes.codeOf(refused)) +
        'workload-evidence link: ' + refused.errors[0]);
    }
    logger.debug("Leaving AgentEvidenceMail.barred(). " + !!refused);
    return refused;
  }

  /**
   * Claims the link, once in the cluster. The row is
   * marked by whoever spends it.
   *
   * @param row - the link
   * @returns `{ ok, handle }`, or the refusal
   */
  private async claim(row: EvidenceLink): Promise<Json> {
    const { log: logger, claims: store } = this.deps;
    logger.debug("Entering AgentEvidenceMail.claim().");
    let claimed: Claimed | null = null;
    try {
      claimed = await store.claim({
        scope: AgentEvidenceMail.CLAIM_SCOPE,
        value: row.tokenHash,
        // The claim outlives the link, so an expired claim never makes a
        // live link usable again.
        ttlMs: AgentEvidenceMail.LIFETIME_MS,
        realm: row.realm
      });
    } catch (e) {
      logger.debug("Caught in AgentEvidenceMail.claim(): " +
        ((e && (e as Error).message) || e));
    }
    const won = !!claimed && claimed.ok === true;
    const used = !won && !!claimed && claimed.reason === 'used';
    logger.debug("Leaving AgentEvidenceMail.claim(). " + won);
    return won ? { ok: true, handle: (claimed as Claimed).handle } : used ?
      this.refuse(AgentEvidenceMail.CODE_SPENT, SPENT) :
      this.refuse(AgentEvidenceMail.CODE_UNCONFIRMED, UNCONFIRMED);
  }

  /**
   * Marks a claimed link spent.
   *
   * @param row - the link
   */
  private spent(row: EvidenceLink): void {
    const { log: logger, links } = this.deps;
    logger.debug("Entering AgentEvidenceMail.spent().");
    links.change(row.offerId, function (copy) {
      copy.spent = true;
    });
    logger.debug("Leaving AgentEvidenceMail.spent().");
  }

  /**
   * One audit row for a link that was mailed. Neither the token nor the
   * address is on it.
   *
   * @param row - the link
   * @param actor - who offered it
   */
  private recordOffer(row: EvidenceLink, actor: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.recordOffer().");
    try {
      this.deps.audit().audit({
        protocol: 'Management API',
        channel: 'https',
        outcome: 'success',
        action: 'agent.evidence.offered',
        actor: actor,
        summary: 'workload-evidence link mailed',
        target: row.agentId,
        detail: { addressee: row.addresseeDn, role: row.addresseeRole,
                  expiresAt: new Date(row.expiresAt).toISOString() }
      });
    } catch (e) {
      // The link is mailed. Losing the row does not call it back.
      logger.debug("Caught in AgentEvidenceMail.recordOffer(): " +
        ((e && (e as Error).message) || e));
    }
    logger.debug("Leaving AgentEvidenceMail.recordOffer().");
  }

  /**
   * Hands `Mail.send` the addressee's directory username and a path. The
   * address is that entry's `mail`, which this module never sees. The
   * token is in the path's fragment and is not logged.
   *
   * @param row - the link just stored
   * @param token - the raw token, not written on the row
   * @returns a refusal, or null when the message was queued
   */
  private deliver(row: EvidenceLink, token: string): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.deliver().");
    const username = this.usernameOf(row.addresseeDn);
    let sent: { ok?: boolean } | null = null;
    try {
      sent = this.deps.mail.send({
        username: username,
        template: AgentEvidenceMail.LINK_TEMPLATE,
        values: {
          username: username,
          agent: row.agentId,
          // Worded in the recipient's language by the mail channel.
          role: { i18n: 'mailValues.agent.role',
                  params: { role: row.addresseeRole } },
          expiresMinutes: String(Math.round(
            AgentEvidenceMail.LIFETIME_MS / 60000))
        },
        links: {
          link: AgentEvidenceMail.SUBMIT_PATH + '#token=' +
            encodeURIComponent(token)
        },
        via: 'workload evidence',
        actor: username
      });
    } catch (e) {
      logger.debug("Caught in AgentEvidenceMail.deliver(): " +
        ((e && (e as Error).message) || e));
    }
    const queued = !!sent && sent.ok === true;
    logger.debug("Leaving AgentEvidenceMail.deliver(). " + queued);
    return queued ? null :
      this.refuse(AgentEvidenceMail.CODE_MAIL, NOT_MAILED);
  }

  /**
   * The real mail channel, required when the first link is sent.
   *
   * @param req - a username, the template, and a path
   * @returns what `Mail.send` answered
   */
  private static sendLink(req: MailRequest): { ok?: boolean } {
    log.debug("Entering AgentEvidenceMail.sendLink().");
    const channel = require('./mail');
    const sent = channel.send(req);
    log.debug("Leaving AgentEvidenceMail.sendLink().");
    return sent;
  }

  /**
   * The username of a person, read from their entry.
   *
   * @param dn - the person's DN
   * @returns the username, or '' where nobody is there
   */
  private usernameOf(dn: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.usernameOf().");
    const found = this.deps.agents().person(String(dn || '').trim());
    const username = String((found && found.username) || '');
    logger.debug("Leaving AgentEvidenceMail.usernameOf(). " + !!username);
    return username;
  }

  /**
   * The link a token opens.
   *
   * @param token - the raw token
   * @returns the link, or null
   */
  private byToken(token: string): EvidenceLink | null {
    const { log: logger, links } = this.deps;
    logger.debug("Entering AgentEvidenceMail.byToken().");
    const keys = token.length > AgentEvidenceMail.TOKEN_MAX ? [] :
      links.keys('token:' + this.hashToken(token));
    const row = keys.length === 1 ? links.get(keys[0]) : null;
    logger.debug("Leaving AgentEvidenceMail.byToken(). " + !!row);
    return row;
  }

  /**
   * A refusal. The code is marked and is not an enumerable field.
   *
   * @param code - the operator's code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refusal {
    const { log: logger, errorCodes: codes } = this.deps;
    logger.debug("Entering AgentEvidenceMail.refuse().");
    const out: Refusal = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    logger.warn(codes.tag(code) + 'workload-evidence link: ' +
      sentence);
    logger.debug("Leaving AgentEvidenceMail.refuse().");
    return out;
  }

  /**
   * Room for one more row. At the cap, expired rows go first.
   *
   * @returns true when a row can be stored
   */
  private roomForAnother(): boolean {
    const { log: logger, links, cap } = this.deps;
    logger.debug("Entering AgentEvidenceMail.roomForAnother().");
    if (links.size() >= cap) {
      const now = this.deps.now();
      links.oldest(now - KEPT_MS, now, AgentStore.batchOf(cap))
        .forEach(function (key) {
          const row = links.get(key);
          if (row && row.expiresAt <= now) {
            links.remove(key);
          }
        });
    }
    const room = links.size() < cap;
    logger.debug("Leaving AgentEvidenceMail.roomForAnother(). " + room);
    return room;
  }

  /**
   * SHA-256 of the raw token, hex. This is the value the claim spends.
   *
   * @param token - the raw token
   * @returns the hex digest
   */
  private hashToken(token: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.hashToken().");
    const out = this.deps.crypto.digest('sha256', token, 'hex');
    logger.debug("Leaving AgentEvidenceMail.hashToken().");
    return out;
  }

  /**
   * A trimmed string within `max`, or ''. A number is not coerced.
   *
   * @param raw - the presented value
   * @param max - the longest string that is still accepted
   * @returns the string
   */
  private trimmed(raw: unknown, max: number): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.trimmed().");
    const text = typeof raw === 'string' ? raw.trim() : '';
    logger.debug("Leaving AgentEvidenceMail.trimmed().");
    return text.length <= max ? text : '';
  }

  /**
   * The input as a record. Anything that is not one is empty.
   *
   * @param input - the caller's argument
   * @returns the record
   */
  private recordOf(input: unknown): Record<string, unknown> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.recordOf().");
    logger.debug("Leaving AgentEvidenceMail.recordOf().");
    return input && typeof input === 'object' && !Array.isArray(input) ?
      input as Record<string, unknown> : {};
  }
}

const evidenceMail = new AgentEvidenceMail(
  AgentEvidenceMail.defaultDeps());

export = evidenceMail;
