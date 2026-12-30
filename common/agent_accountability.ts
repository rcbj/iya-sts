// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_accountability.ts
//
// ---------------------------------------------------------------------------
// THE SIGNED ACCOUNTABILITY RECORD OF A REALM'S AGENTS (#3028, section 23).
//
// One row for each agent (`agent_inventory.ts`): what it is for, what it
// reaches, what it runs as, who owns, deputises, sponsors and operates it,
// the classes of its operations and who approves them, what it may never do,
// when it is stopped, its last drill and its last review. One person, whom
// the realm names in `agents.accountablePerson`, signs for all of them.
//
// WHAT IS SIGNED. The rows' digests, in the order of the agents' ids, with
// what the realm says of every agent (its never lists, its classes, the
// digest of its policy about agents), give ONE digest. This service signs a
// statement of that digest, of who signed, when, and how they had signed in,
// with a key of the realm. Nobody can sign what they did not see: the digest
// they were shown comes back with the signature, and is computed again.
//
// WHAT CHANGED AFTERWARDS SHOWS. Nothing marks the record as changed; it is
// compared. Each row's digest is kept from the signing, so a page of rows
// says of each whether it is still what was signed, and `check()` says it of
// the whole.
//
// WHO MAY SIGN IS THE ACCESS-CONTROL POLICY'S to say (`agent-accountability`,
// `sign`): the person the realm names, with a recent sign-in that a phishing
// site cannot repeat. The door says what the sign-in was.
//
// A SIGNATURE HERE IS A STATEMENT AND NOT AUTHORITY: no decision reads it.
//
// ONE SIGNING AT A TIME in a realm, on whichever node (`agents.record`), and
// the record is written last: a node that stops before that leaves the
// earlier record as it was.
//
// THE PERSON IS AN ENTRY AND NOT A NAME. The setting holds the name an
// administrator wrote, and beside it a row here holds whose entry had that
// name when it was set (`agent_party.ts`). Whoever has the name later is not
// who was meant, and once the entry is gone the realm names nobody until the
// setting is changed. A name out of a configuration file has no moment of
// being set, so it is resolved once, the first time somebody asks. Emptying
// the setting forgets the entry.
//
// A library. It registers no route.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import stsCrypto = require('./crypto');
import errorCodes = require('./error_codes');
import config = require('./config');
import realms = require('./realms');
import signaturePolicy = require('./signature_policy');
import claims = require('../cluster/cluster_claims');
import AgentStore = require('./agent_store');
import inventory = require('./agent_inventory');
import operations = require('./agent_operations');
import agentParty = require('./agent_party');
import writeScope = require('../persistence/write_scope');

type Json = any;

/** The signed record, or some of the digests it was made of. */
interface AccountRow {
  /**
   * `record`, `person`, or the record and the part, as `partKey()` gives it.
   */
  id: string;
  recordId: string;
  statement: string;
  digest: string;
  /** The agents of this part, and the digest each had. */
  agents: Record<string, string>;
  /** On `person` alone: the setting's value, and the entry it is. */
  name?: string;
  ref?: string;
}

const SETTING = 'agents.accountablePerson';

const CURRENT = 'record';
const PERSON = 'person';
const SCOPE = 'agents.record';
const CLAIM_MS = 120000;

/** The type in the statement's header, so that it is no token of ours. */
const TYPE = 'agent-accountability+jwt';

const PER_PAGE = 25;

const CHANGED = 'The record has changed since you were shown it. Read it ' +
  'again, then sign it.';
const BUSY = 'Somebody is signing the record. Try again in a minute.';
const UNSTORED = 'The signed record could not be stored. Send it again.';

const sharedRows = AgentStore.shared<AccountRow>({
  persist: 'agents.accountability',
  indexBy: (row: AccountRow): string[] => row.id === CURRENT ||
    row.id === PERSON ? [] : ['parts']
});

interface AccountDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  store: AgentStore<AccountRow>;
  inventory: typeof inventory;
  /** What the realm says of every agent. */
  rules(): Json;
  person(): string;
  /** What is stored for the entry at a DN. */
  party: { bind(dn: string): string };
  /** Whether a request that writes is being answered. */
  writing(): boolean;
  governance(): Json;
  administration(): Json;
  register(): Json;
  claims: { claim(opts: Json): Promise<Json>;
            release(handle: Json): Promise<Json> };
  audit(): Json;
  issuer(): string;
  sign(payload: Json): Promise<string>;
  verify(statement: string): Json;
  now(): number;
}

/** What a walk over the rows gives. */
interface Computed {
  digest: string;
  count: number;
  rows: Map<string, string>;
}

/**
 * Computes, signs and compares the accountability record (#3028).
 */
class AgentAccountability {
  private readonly deps: AccountDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<AccountDeps>) {
    this.deps = Object.assign(AgentAccountability.defaultDeps(),
                              deps || {});
  }

  /**
   * The registers, the realm's settings and its key.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): AccountDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      store: sharedRows,
      inventory: inventory,
      rules: function (): Json {
        // THE REALM'S LAYER (#3584): the record states the realm's rules,
        // and each host's own classes are on the host, so the resolver is
        // asked about no chain here.
        const realm = operations.ofRealm();
        const policy = require('../xacml/agent_tool_policy').load();
        return { never: realm.forbidden,
          classes: realm.classes.map((one) => one.operation + '=' + one.of),
          policy: { name: policy.ref.name, digest: policy.ref.digest } };
      },
      person: function (): string {
        return String(config
          .value(SETTING) || '').trim();
      },
      party: agentParty,
      writing: (): boolean => writeScope.active(),
      governance: (): Json => require('./agent_governance'),
      administration: (): Json => require('./agent_administration'),
      register: (): Json => require('./agents'),
      claims: claims,
      audit: (): Json => require('./audit'),
      issuer: function (): string {
        return String(realms.currentId());
      },
      sign: function (payload: Json): Promise<string> {
        // certificate-header: none — a statement kept here and checked with
        // the realm's published keys, by `kid`.
        return helpers.signJwtAsOffLoop(payload,
          signaturePolicy.defaultJoseAlg(), null, { header: { typ: TYPE } });
      },
      verify: (statement: string): Json =>
        helpers.verifyOwnJws(statement, {}),
      now: Date.now
    };
  }

  private refuse(code: string, sentence: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentAccountability.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.debug("Leaving AgentAccountability.refuse().");
    return out;
  }

  // The part of a record an agent's digest is kept in: one of 256, by the
  // beginning of its id, so that one page reads a few of them.
  private static partKey(recordId: string, agentId: string): string {
    helpers.log.debug("Entering AgentAccountability.partKey().");
    helpers.log.debug("Leaving AgentAccountability.partKey().");
    return recordId + ' ' + agentId.slice(0, 2).toLowerCase();
  }

  private static digest(value: Json): string {
    helpers.log.debug("Entering AgentAccountability.digest().");
    helpers.log.debug("Leaving AgentAccountability.digest().");
    return stsCrypto.sha256Base64Url(
      Buffer.from(stsCrypto.jcsCanonicalJson(value), 'utf8'));
  }

  /**
   * The digest of what the record states of one agent.
   *
   * @param row - the agent's row
   * @returns the digest
   */
  digestOf(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.digestOf().");
    log.debug("Leaving AgentAccountability.digestOf().");
    return AgentAccountability.digest(this.deps.inventory.accountable(row));
  }

  // Every row's digest, and the one of all of them.
  private async compute(): Promise<Computed> {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.compute().");
    const rows = new Map<string, string>();
    await this.deps.inventory.each((held: Json): void => {
      rows.set(held.identifier,
               this.digestOf(this.deps.inventory.rowOf(held)));
    });
    const out = { count: rows.size, rows: rows,
      digest: AgentAccountability.digest({ rules: this.deps.rules(),
                                           agents: Array.from(rows) }) };
    log.debug("Leaving AgentAccountability.compute(). " + out.count);
    return out;
  }

  /**
   * The person who answers for the realm's agents.
   *
   * @returns their DN now, or '' when the realm names nobody, or somebody
   *   whose entry is gone; it throws where the directory cannot be read
   */
  accountable(): string {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.accountable().");
    const name = this.deps.person();
    const held = name ? this.deps.store.get(PERSON) : null;
    const dn = !name ? '' : held && held.name === name
      ? this.deps.governance().dnOf(held.ref) : this.settle(name);
    log.debug("Leaving AgentAccountability.accountable(). " + !!dn);
    return dn;
  }

  // Resolves a name and keeps whose entry it is. A name nobody has yet keeps
  // nothing, and is asked about again.
  private settle(name: string): string {
    const { log, store } = this.deps;
    log.debug("Entering AgentAccountability.settle().");
    const dn = String(this.deps.governance().dnOf(name) || '');
    const ref = dn ? this.deps.party.bind(dn) : '';
    if (agentParty.isEntry(ref)) {
      store.put(PERSON, { id: PERSON, recordId: '', statement: '',
                          digest: '', agents: {}, name: name, ref: ref });
    } else if (store.get(PERSON)) {
      store.remove(PERSON);
    }
    log.debug("Leaving AgentAccountability.settle(). " + !!dn);
    return dn;
  }

  /**
   * Follows a change of the setting in the ambient realm: another name is
   * another entry, and an empty one forgets it. Only the request that makes
   * the change does so: another node hears of the setting and of the row, and
   * a service that starts has its settings before its rows.
   */
  follow(): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentAccountability.follow().");
    const name = this.deps.person();
    const held = store.get(PERSON);
    if (!this.deps.writing()) {
      log.debug("Leaving AgentAccountability.follow(). Not the writer.");
      return;
    }
    if (held && !name) {
      store.remove(PERSON);
    } else if (name && (!held || held.name !== name)) {
      this.settle(name);
    }
    log.debug("Leaving AgentAccountability.follow().");
  }

  /**
   * Asks the policy whether a caller may read or sign the record.
   *
   * @param caller - who asks, as `agent_administration.ts` describes them
   * @param act - `read` or `sign`
   * @param signIn - for `sign`, what the sign-in was
   * @returns null, or the refusal
   */
  refusal(caller: Json, act: string, signIn?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.refusal(). " + act);
    const administration = this.deps.administration();
    const out = administration.decide({ kind: 'agent-accountability',
      id: '', act: act, caller: caller, signIn: signIn,
      relations: administration.relations(caller,
        { accountable: this.accountable() }) });
    log.debug("Leaving AgentAccountability.refusal(). " + !!out);
    return out;
  }

  /**
   * The stored record with what its statement says.
   *
   * @returns the record, with `valid` for whether a key of the realm still
   *   proves the statement; null for none
   */
  signed(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.signed().");
    const row = this.deps.store.get(CURRENT);
    if (!row) {
      log.debug("Leaving AgentAccountability.signed(). None.");
      return null;
    }
    let said: Json = null;
    try {
      said = this.deps.verify(row.statement);
    } catch (e) {
      log.debug("Caught in AgentAccountability.signed(): " +
        ((e && (e as Error).message) || e));
    }
    const valid = !!said && said.digest === row.digest &&
      said.id === row.recordId;
    log.debug("Leaving AgentAccountability.signed(). " + valid);
    return { id: row.recordId, valid: valid, digest: row.digest,
      statement: row.statement, signer: valid ? said.signer : '',
      signedAt: valid ? said.signedAt : '', agents: valid ? said.agents : 0 };
  }

  /**
   * Whether an agent's row is still what was signed.
   *
   * @param row - the agent's row
   * @param record - what `signed()` answered: one proof for many rows
   * @returns true when it is; false when it changed, is new, or no record
   *   that a key of the realm proves is there
   */
  holds(row: Json, record: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.holds().");
    const part = record && record.valid ? this.deps.store.get(
      AgentAccountability.partKey(record.id, row.id)) : null;
    const yes = !!part && part.agents[row.id] === this.digestOf(row);
    log.debug("Leaving AgentAccountability.holds(). " + yes);
    return yes;
  }

  /**
   * Compares the whole record with what was signed.
   *
   * @returns the digest now, how many agents there are, `state` (`none`,
   *   `signed`, `changed` or `unverifiable`), and how many rows changed,
   *   are new or are gone
   */
  async check(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.check().");
    const now = await this.compute();
    const record = this.signed();
    const out = { digest: now.digest, agents: now.count, state: 'none',
                  changed: 0, added: 0, removed: 0 };
    if (record && !record.valid) {
      out.state = 'unverifiable';
    } else if (record) {
      out.state = record.digest === now.digest ? 'signed' : 'changed';
      let kept = 0;
      const parts = new Map<string, Json>();
      now.rows.forEach((digest, id): void => {
        const key = AgentAccountability.partKey(record.id, id);
        if (!parts.has(key)) {
          parts.set(key, (this.deps.store.get(key) || { agents: {} }).agents);
        }
        const was = parts.get(key)[id];
        kept += was ? 1 : 0;
        out.added += was ? 0 : 1;
        out.changed += was && was !== digest ? 1 : 0;
      });
      out.removed = Math.max(0, record.agents - kept);
    }
    log.debug("Leaving AgentAccountability.check(). " + out.state);
    return out;
  }

  /**
   * One page of the record.
   *
   * @param query - `page`, and `check` for the comparison of the whole
   * @returns the page's rows with whether each is as signed, the record,
   *   who the realm names, and the comparison where it was asked for
   */
  async view(query: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.view().");
    const register = this.deps.register();
    const ids: string[] = register.ids();
    const pages = Math.max(1, Math.ceil(ids.length / PER_PAGE));
    const asked = Math.floor(Number(query && query.page));
    const page = Math.min(pages, asked >= 1 ? asked : 1);
    const record = this.signed();
    const rows: Json[] = [];
    ids.slice((page - 1) * PER_PAGE, page * PER_PAGE).forEach((id): void => {
      const held = register.one(id);
      if (held) {
        const row = this.deps.inventory.rowOf(held);
        rows.push(Object.assign({}, this.deps.inventory.accountable(row),
                                { signed: this.holds(row, record) }));
      }
    });
    const whole = String((query && query.check) || '') === 'true';
    const out = { accountable: this.accountable() || null,
      record: record, rules: this.deps.rules(),
      check: whole ? await this.check() : null, rows: rows,
      paging: { page: page, pages: pages, per: PER_PAGE,
                total: ids.length } };
    log.debug("Leaving AgentAccountability.view(). " + rows.length);
    return out;
  }

  /**
   * Signs the record as it was shown.
   *
   * @param caller - who signs
   * @param digest - the digest they were shown
   * @param signIn - `age`, `limit` and `classes` for the policy, with the
   *   sign-in's `methods` and `at` for the statement
   * @returns `{ ok, record }`, or the refusal
   */
  async sign(caller: Json, digest: string, signIn: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentAccountability.sign().");
    const refused = this.refusal(caller, 'sign', { age: signIn.age,
      limit: signIn.limit, classes: signIn.classes });
    if (refused) {
      log.debug("Leaving AgentAccountability.sign(). Not permitted.");
      return refused;
    }
    const claimed = await this.deps.claims.claim({ scope: SCOPE,
      value: CURRENT, ttlMs: CLAIM_MS });
    if (!claimed || claimed.ok !== true) {
      log.debug("Leaving AgentAccountability.sign(). Not claimed.");
      return this.refuse('STS-AGENT-0731', BUSY);
    }
    let out: Json;
    try {
      // Whom the realm names can change while the record is computed.
      out = await this.write(caller, digest, signIn, () => this.refusal(
        typeof caller.again === 'function' ? caller.again() : caller, 'sign',
        { age: signIn.age, limit: signIn.limit, classes: signIn.classes }));
    } finally {
      await this.deps.claims.release(claimed.handle);
    }
    log.debug("Leaving AgentAccountability.sign(). " + out.ok);
    return out;
  }

  private async write(caller: Json, digest: string, signIn: Json,
      late?: () => Json): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering AgentAccountability.write().");
    const now = await this.compute();
    if (!digest || now.digest !== digest) {
      log.debug("Leaving AgentAccountability.write(). Changed.");
      return this.refuse('STS-AGENT-0729', CHANGED);
    }
    const id = stsCrypto.randomUuid();
    const statement = await this.deps.sign({ id: id,
      realm: this.deps.issuer(), digest: now.digest,
      digestMethod: 'SHA-256 of RFC 8785 JSON', agents: now.count,
      signer: caller.dn, signedAt: new Date(this.deps.now()).toISOString(),
      signIn: { at: signIn.at || '', methods: signIn.methods || [] } });
    const refused = late ? late() : null;
    if (refused) {
      log.debug("Leaving AgentAccountability.write(). No longer permitted.");
      return refused;
    }
    const old = store.keys('parts');
    const parts = new Map<string, Record<string, string>>();
    now.rows.forEach(function (one, agentId): void {
      const key = AgentAccountability.partKey(id, agentId);
      parts.set(key, Object.assign(parts.get(key) || {},
                                   { [agentId]: one }));
    });
    parts.forEach(function (agents, key): void {
      store.put(key, { id: key, recordId: id, statement: '', digest: '',
                       agents: agents });
    });
    store.put(CURRENT, { id: CURRENT, recordId: id, statement: statement,
                         digest: now.digest, agents: {} });
    old.forEach((key) => store.remove(key));
    const record = this.signed();
    if (!record || record.id !== id || !record.valid) {
      log.debug("Leaving AgentAccountability.write(). Not stored.");
      return this.refuse('STS-AGENT-0730', UNSTORED);
    }
    this.deps.audit().audit({ action: 'agent.accountability.signed',
      outcome: 'success', protocol: 'Account API', channel: 'https',
      actor: caller.name, target: id,
      summary: 'the accountability record of the agents was signed',
      detail: { digest: now.digest, agents: now.count } });
    log.debug("Leaving AgentAccountability.write().");
    return { ok: true, record: record };
  }
}

const shared = new AgentAccountability();

// The setting can be a realm's own or the process's, which every realm
// without one of its own takes.
config.onOverridesChanged(function (keys: string[]): void {
  if ((keys || []).indexOf(SETTING) >= 0) {
    realms.list().forEach(function (realm: Json): void {
      try {
        realms.run(realm, () => shared.follow());
      } catch (e) {
        // That realm resolves the name when somebody asks for it.
        helpers.log.debug("Caught in a change of " + SETTING + ": " +
          ((e && (e as Error).message) || e));
      }
    });
  }
});
realms.onChange(function (id: string, _what: string, info: Json): void {
  const realm = ((info && info.fields) || []).indexOf(SETTING) >= 0
    ? realms.get(id) : null;
  if (realm) {
    realms.run(realm, () => shared.follow());
  }
});

/**
 * The signed accountability record of a realm's agents (#3028).
 *
 * @namespace
 */
export = {
  AgentAccountability: AgentAccountability,
  TYPE: TYPE,
  accountable: (): string => shared.accountable(),
  refusal: (caller: Json, act: string, signIn?: Json): Json =>
    shared.refusal(caller, act, signIn),
  signed: (): Json => shared.signed(),
  holds: (row: Json, record: Json): boolean => shared.holds(row, record),
  check: (): Promise<Json> => shared.check(),
  view: (query: Json): Promise<Json> => shared.view(query),
  sign: (caller: Json, digest: string, signIn: Json): Promise<Json> =>
    shared.sign(caller, digest, signIn)
};
