// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_mail.ts
//
// ---------------------------------------------------------------------------
// THE WORKLOAD-EVIDENCE LINK (#3028, section 18).
//
// offer() mints a random token, mails it and keeps only its SHA-256.
// The raw token is never stored, so reveal() cannot repeat the mailed
// one: it mints a second token for the same link, once, and keeps that
// one's hash beside the first. Either token spends the one link. The
// row, which every process shares (`common/agent_store.ts`), keeps the
// hashes, the agent, the digest, the addressee's DN and role,
// the realm, and an expiry this module sets: fifteen minutes from its
// own clock. A caller cannot name the expiry, and the body is not an
// address. `address`, `email`, `to`, `mail`, `recipient` and `mailto`
// are refused. The directory is where the address is read, and this
// module does not read it: `Mail.send` takes the addressee's
// directory username, and the address is that entry's `mail`.
//
// submit() takes the token, the text, and the actor's DN. The text
// is that argument. It is not copied off the offer, and it is not
// written on the row. The actor must be the addressee. The spend is
// cluster_claims.claim() with scope `agent-evidence` and the hash as
// the value, so a second submit is refused even from another
// process. reveal() spends a claim of its own the same way. An expired link is refused before that claim, and a
// missing digest is refused at offer.
//
// The role is owner, operator, or administrator. Anyone else is
// refused. Codes STS-AGENT-0260 through STS-AGENT-0274 are marked
// on the refusal and are not registered in the table by this file.
//
// After the row is stored, the link is mailed. The path is this
// service's own (`/agent-evidence/submit`); mail puts the pinned
// origin in front of it. The token is in that path and is not logged.
// If `send` refuses or throws, the offer is refused and the row is
// dropped, so reveal has nothing. A second submit still spends once.
// A library. It registers no route. The list holds at most CAP rows.
// An offer that finds it full drops expired rows first, so a full
// list of expired links does not refuse the next offer forever.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import AgentStore = require('./agent_store');
import claims = require('../cluster/cluster_claims');

type Json = any;

const log = bunyan.createLogger({ name: 'sts-agent-evidence-mail' });
config.registerLogger(log);

const NAME_AGENT = 'Name the agent.';
const NAME_DIGEST = 'Name the workload-evidence digest.';
const NAME_ADDRESSEE = 'Name the person the link is for.';
const BAD_ROLE = 'The link goes to the owner, an operator, or ' +
  'an administrator.';
const ADDRESS = 'The address is not taken from the request.';
const FULL = 'The list of workload-evidence links is full.';
const NO_TOKEN = 'That workload-evidence link has no token to reveal.';
const NAME_TOKEN = 'Name the link.';
const UNKNOWN = 'No such workload-evidence link.';
const EXPIRED = 'That workload-evidence link has expired.';
const NAME_TEXT = 'Submit the evidence text.';
const LONG_TEXT = 'The evidence text was rejected.';
const SPENT = 'That workload-evidence link was already used.';
const UNCONFIRMED = 'The workload-evidence link could not be ' +
  'confirmed unused.';
const NAME_REALM = 'Name the realm.';

const ADDRESS_KEYS = ['address', 'email', 'to', 'mail', 'recipient',
  'mailto'];

const NOT_MAILED = 'The workload-evidence link could not be mailed.';

const DIGEST_HEX = /^[0-9a-fA-F]{64}$/;

// A mail value: text, or a `mailValues` message the channel words in the
// recipient's language (`common/mail.ts`).
type MailValue = string | { i18n: string; params: { [key: string]: string } };

interface Refusal {
  ok: false;
  errors: string[];
}

interface Offered {
  ok: true;
  offerId: string;
  expiresAt: number;
}

interface Revealed {
  ok: true;
  token: string;
}

interface Submitted {
  ok: true;
  agentId: string;
  digest: string;
  text: string;
  addresseeDn: string;
  addresseeRole: string;
  realm: string;
}

interface StoredLink {
  ok: true;
  link: EvidenceLink;
}

interface EvidenceLink {
  offerId: string;
  tokenHash: string;
  /** The hash of the token reveal() minted, or ''. */
  revealedHash: string;
  agentId: string;
  digest: string;
  addresseeDn: string;
  addresseeRole: string;
  realm: string;
  expiresAt: number;
  spent: boolean;
}

interface ClaimAnswer {
  ok?: boolean;
  reason?: string;
}

interface ReadOk {
  kind: 'ok';
  value: string;
}

interface ReadMissing {
  kind: 'missing';
}

interface ReadLong {
  kind: 'long';
}

type ReadValue = ReadOk | ReadMissing | ReadLong;

interface EvidenceDeps {
  log: {
    debug(message: string): void;
    warn(message: string): void;
  };
  errorCodes: {
    mark(target: object, code: string): object;
    tag(code: string): string;
  };
  crypto: {
    digest(algorithm: string, data: string, encoding: string): string;
    randomToken(bits: number): string;
  };
  claims: {
    claim(opts: {
      scope: string;
      value: string;
      ttlMs: number;
      realm: string;
    }): Promise<ClaimAnswer>;
  };
  // The policy's answer on whether the caller of a submission is the person
  // the link was sent to: a refusal, or null.
  mayAnswer(record: Json, link: EvidenceLink): Refusal | null;
  now(): number;
  cap: number;
  links: AgentStore<EvidenceLink>;
  mail: {
    send(req: {
      username: string;
      template: string;
      values?: { [key: string]: MailValue };
      links?: { [key: string]: string };
      via?: string;
      actor?: string;
    }): { ok?: boolean };
  };
}

const LINK_ROWS = {
  persist: 'agents.evidence',
  // The offer id is random and never reused.
  tombstone: true,
  indexBy: function (row: EvidenceLink): string[] {
    return [row.tokenHash, row.revealedHash].filter(Boolean)
      .map(function (hash) {
        return 'token:' + hash;
      });
  },
  // A link only moves forward: revealed, then spent.
  mergeRow: function (mine: EvidenceLink, theirs: EvidenceLink):
      EvidenceLink {
    log.debug("Entering mergeLink().");
    log.debug("Leaving mergeLink().");
    return Object.assign({}, mine, {
      revealedHash: mine.revealedHash > theirs.revealedHash
        ? mine.revealedHash : theirs.revealedHash,
      spent: mine.spent || theirs.spent
    });
  },
  expiresAt: function (row: EvidenceLink): number {
    return row.expiresAt;
  }
};

const sharedLinks = AgentStore.shared<EvidenceLink>(LINK_ROWS);

/**
 * The emailed workload-evidence link (#3028).
 *
 * Every instance reads the links all processes share, unless a test
 * gives it a store of its own.
 * `offer` mails the link. It does not issue a second token.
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

  /** The claim that lets one caller reveal a link. */
  static readonly REVEAL_SCOPE = 'agent-evidence-reveal';

  /** The message. The subject does not carry the token. */
  static readonly LINK_TEMPLATE = 'agent-evidence-link';

  /**
   * The path mail turns into a link on this service's pinned origin.
   * Not a request Host and not a caller URL.
   */
  static readonly SUBMIT_PATH = '/agent-evidence/submit';

  /** The longest evidence text submit() will accept. It is not stored. */
  static readonly TEXT_MAX = 4096;

  static readonly AGENT_MAX = 128;

  static readonly DN_MAX = 2048;

  static readonly REALM_MAX = 128;

  /** Longer than any token this module mints. A longer one matches nothing. */
  static readonly TOKEN_MAX = 512;

  static readonly CODE_AGENT = 'STS-AGENT-0260';
  static readonly CODE_DIGEST = 'STS-AGENT-0261';
  static readonly CODE_ADDRESSEE = 'STS-AGENT-0262';
  static readonly CODE_ROLE = 'STS-AGENT-0263';
  static readonly CODE_ADDRESS = 'STS-AGENT-0264';
  static readonly CODE_FULL = 'STS-AGENT-0265';
  static readonly CODE_REVEAL = 'STS-AGENT-0266';
  static readonly CODE_TOKEN = 'STS-AGENT-0267';
  static readonly CODE_UNKNOWN = 'STS-AGENT-0268';
  static readonly CODE_EXPIRED = 'STS-AGENT-0269';
  static readonly CODE_TEXT = 'STS-AGENT-0271';
  static readonly CODE_SPENT = 'STS-AGENT-0272';
  static readonly CODE_UNCONFIRMED = 'STS-AGENT-0273';
  static readonly CODE_REALM = 'STS-AGENT-0274';

  /** The relay refused the message, or send() threw. */
  static readonly CODE_MAIL = 'STS-AGENT-0300';

  private readonly deps: EvidenceDeps;

  /**
   * @param deps - the clock, the claim store, and the hash; omitted
   *   uses this module's own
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
   * @returns the real claim store, clock, and hash
   */
  static defaultDeps(): EvidenceDeps {
    log.debug("Entering AgentEvidenceMail.defaultDeps().");
    const deps: EvidenceDeps = {
      log: log,
      errorCodes: errorCodes,
      crypto: stsCrypto,
      claims: claims,
      mayAnswer: AgentEvidenceMail.mayAnswer,
      now: function () {
        return Date.now();
      },
      cap: AgentEvidenceMail.CAP,
      links: sharedLinks,
      mail: { send: AgentEvidenceMail.sendLink }
    };
    log.debug("Leaving AgentEvidenceMail.defaultDeps().");
    return deps;
  }

  /**
   * Asks the access-control policy whether the caller may submit through
   * this link. Who the link was sent to is the stored link's.
   *
   * @param record - the submission, whose `caller` its door built
   * @param link - the stored link
   * @returns the refusal, or null
   */
  static mayAnswer(record: Json, link: EvidenceLink): Refusal | null {
    log.debug("Entering AgentEvidenceMail.mayAnswer().");
    const administration = require('./agent_administration');
    const caller = (record && record.caller) || administration.describe({
      standing: ['none'] });
    const held = administration.objectFacts(caller, 'agent', link.agentId);
    const refused = administration.decide({ kind: 'agent-evidence',
      id: link.agentId, act: 'submit', aspect: 'answer-link',
      caller: caller, state: held.state,
      relations: held.relations.concat(administration.relations(
        { ...caller, keys: caller.dn ? caller.keys.slice(0, 1) : [] },
        { addressee: [link.addresseeDn] })) });
    log.debug("Leaving AgentEvidenceMail.mayAnswer(). " + !!refused);
    return refused;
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
   * Stores a link. The expiry is fifteen minutes on this clock. The
   * raw token is not in the result and not on the row.
   *
   * @param input - agentId, digest, addresseeDn, addresseeRole, realm
   * @returns the offer id and the expiry, or one sentence
   */
  offer(input: unknown): Offered | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.offer().");
    const record = this.recordOf(input);
    if (!record) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_AGENT,
        NAME_AGENT);
      logger.debug("Leaving AgentEvidenceMail.offer(). Not a record.");
      return refusal;
    }
    if (this.addressSupplied(record)) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_ADDRESS,
        ADDRESS);
      logger.debug("Leaving AgentEvidenceMail.offer(). Address.");
      return refusal;
    }
    const agentId = this.trimmed(record.agentId,
      AgentEvidenceMail.AGENT_MAX);
    if (!agentId) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_AGENT,
        NAME_AGENT);
      logger.debug("Leaving AgentEvidenceMail.offer(). Agent.");
      return refusal;
    }
    const digest = this.digestValue(record.digest);
    if (!digest) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_DIGEST,
        NAME_DIGEST);
      logger.debug("Leaving AgentEvidenceMail.offer(). Digest.");
      return refusal;
    }
    const addresseeDn = this.trimmed(record.addresseeDn,
      AgentEvidenceMail.DN_MAX);
    if (!addresseeDn) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_ADDRESSEE,
        NAME_ADDRESSEE);
      logger.debug("Leaving AgentEvidenceMail.offer(). Addressee.");
      return refusal;
    }
    const addresseeRole = this.roleValue(record.addresseeRole);
    if (!addresseeRole) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_ROLE,
        BAD_ROLE);
      logger.debug("Leaving AgentEvidenceMail.offer(). Role.");
      return refusal;
    }
    const realm = this.trimmed(record.realm,
      AgentEvidenceMail.REALM_MAX);
    if (!realm) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_REALM,
        NAME_REALM);
      logger.debug("Leaving AgentEvidenceMail.offer(). Realm.");
      return refusal;
    }
    if (!this.roomForAnother()) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_FULL, FULL);
      logger.debug("Leaving AgentEvidenceMail.offer(). Full.");
      return refusal;
    }
    const token = this.deps.crypto.randomToken(256);
    const tokenHash = this.hashToken(token);
    const offerId = this.deps.crypto.randomToken(256);
    const expiresAt = this.deps.now() + AgentEvidenceMail.LIFETIME_MS;
    const row: EvidenceLink = {
      offerId: offerId,
      tokenHash: tokenHash,
      revealedHash: '',
      agentId: agentId,
      digest: digest,
      addresseeDn: addresseeDn,
      addresseeRole: addresseeRole,
      realm: realm,
      expiresAt: expiresAt,
      spent: false
    };
    this.deps.links.put(offerId, row);
    // The row is stored. Mail reads the directory address from the
    // username. A refusal or a throw drops the row, so reveal has
    // nothing and the offer does not succeed.
    const mailed = this.deliver(row, token);
    if (mailed) {
      this.deps.links.remove(offerId);
      logger.debug("Leaving AgentEvidenceMail.offer(). Not mailed.");
      return mailed;
    }
    const out: Offered = {
      ok: true,
      offerId: offerId,
      expiresAt: expiresAt
    };
    logger.debug("Leaving AgentEvidenceMail.offer().");
    return out;
  }

  /**
   * A token for the link, once: a new one, because the mailed token is
   * stored as its hash alone. A second call, in this process or in any
   * other, has nothing left to return.
   *
   * @param input - `{ offerId }` from offer()
   * @returns the token, or one sentence
   */
  async reveal(input: unknown): Promise<Revealed | Refusal> {
    const { log: logger, links, claims: store } = this.deps;
    logger.debug("Entering AgentEvidenceMail.reveal().");
    const record = this.recordOf(input);
    const offerId = record ?
      this.trimmed(record.offerId, AgentEvidenceMail.TOKEN_MAX) : null;
    const row = offerId ? links.get(offerId) : null;
    if (!offerId || !row || row.revealedHash || row.spent ||
        row.expiresAt <= this.deps.now()) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_REVEAL,
        NO_TOKEN);
      logger.debug("Leaving AgentEvidenceMail.reveal(). None.");
      return refusal;
    }
    let claimed: ClaimAnswer | null = null;
    try {
      claimed = await store.claim({
        scope: AgentEvidenceMail.REVEAL_SCOPE,
        value: row.tokenHash,
        ttlMs: this.ttlOf(row),
        realm: row.realm
      });
    } catch (e) {
      // Not known to be the first call, so no token is minted.
      logger.debug("Caught in AgentEvidenceMail.reveal(): " +
        ((e && (e as Error).message) || e));
    }
    if (!claimed || claimed.ok !== true) {
      const used = !!claimed && claimed.reason === 'used';
      const refusal = used
        ? this.refuse(AgentEvidenceMail.CODE_REVEAL, NO_TOKEN)
        : this.refuse(AgentEvidenceMail.CODE_UNCONFIRMED, UNCONFIRMED);
      logger.debug("Leaving AgentEvidenceMail.reveal(). Not claimed.");
      return refusal;
    }
    const token = this.deps.crypto.randomToken(256);
    const hash = this.hashToken(token);
    links.change(offerId, function (copy) {
      copy.revealedHash = hash;
    });
    logger.debug("Leaving AgentEvidenceMail.reveal().");
    return { ok: true, token: token };
  }

  /**
   * Spends the link. The text is the argument, not a value stored
   * when the link was offered. The actor must be the addressee. The
   * claim value is the hash.
   *
   * @param input - token, text, and the caller the server resolved
   * @returns the digest and the submitted text, or one sentence
   */
  submit(input: unknown): Promise<Submitted | Refusal> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.submit().");
    const record = this.recordOf(input);
    const token = this.tokenOf(record ? record.token : undefined);
    if (token.kind === 'missing') {
      const refusal = this.refuse(AgentEvidenceMail.CODE_TOKEN,
        NAME_TOKEN);
      logger.debug("Leaving AgentEvidenceMail.submit(). No token.");
      return Promise.resolve(refusal);
    }
    if (token.kind === 'long') {
      const refusal = this.refuse(AgentEvidenceMail.CODE_UNKNOWN,
        UNKNOWN);
      logger.debug("Leaving AgentEvidenceMail.submit(). Long token.");
      return Promise.resolve(refusal);
    }
    const row = this.byToken(token.value);
    if (!row) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_UNKNOWN,
        UNKNOWN);
      logger.debug("Leaving AgentEvidenceMail.submit(). Unknown.");
      return Promise.resolve(refusal);
    }
    if (row.expiresAt <= this.deps.now()) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_EXPIRED,
        EXPIRED);
      logger.debug("Leaving AgentEvidenceMail.submit(). Expired.");
      return Promise.resolve(refusal);
    }
    const barred = this.deps.mayAnswer(record, row);
    if (barred) {
      logger.debug("Leaving AgentEvidenceMail.submit(). Actor.");
      return Promise.resolve(barred);
    }
    const text = this.evidenceText(record ? record.text : undefined);
    if (text.kind === 'missing') {
      const refusal = this.refuse(AgentEvidenceMail.CODE_TEXT,
        NAME_TEXT);
      logger.debug("Leaving AgentEvidenceMail.submit(). Text.");
      return Promise.resolve(refusal);
    }
    if (text.kind === 'long') {
      const refusal = this.refuse(AgentEvidenceMail.CODE_TEXT,
        LONG_TEXT);
      logger.debug("Leaving AgentEvidenceMail.submit(). Long text.");
      return Promise.resolve(refusal);
    }
    if (row.spent) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_SPENT, SPENT);
      logger.debug("Leaving AgentEvidenceMail.submit(). Spent.");
      return Promise.resolve(refusal);
    }
    const ttlMs = this.ttlOf(row);
    let pending: Promise<ClaimAnswer>;
    try {
      pending = this.deps.claims.claim({
        scope: AgentEvidenceMail.CLAIM_SCOPE,
        value: row.tokenHash,
        ttlMs: ttlMs,
        realm: row.realm
      });
    } catch (e) {
      // claim() does not reject. A throw is a broken dependency, and
      // the link stays unspent so the person can retry.
      logger.debug("Caught in AgentEvidenceMail.submit(): " +
        ((e && (e as Error).message) || e));
      const refusal = this.refuse(AgentEvidenceMail.CODE_UNCONFIRMED,
        UNCONFIRMED);
      logger.debug("Leaving AgentEvidenceMail.submit(). Throw.");
      return Promise.resolve(refusal);
    }
    const self = this;
    logger.debug("Leaving AgentEvidenceMail.submit().");
    return Promise.resolve(pending).then(function (claimed) {
      return self.afterClaim(row, text.value, claimed);
    }, function (e) {
      self.deps.log.debug("Caught in AgentEvidenceMail.submit(): " +
        ((e && (e as Error).message) || e));
      return self.refuse(AgentEvidenceMail.CODE_UNCONFIRMED,
        UNCONFIRMED);
    });
  }

  /**
   * The row that was stored. It has the hash and not the token, and
   * it has the digest and not the submitted text.
   *
   * @param input - `{ offerId }`
   * @returns a copy of the row, or one sentence
   */
  stored(input: unknown): StoredLink | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.stored().");
    const record = this.recordOf(input);
    const offerId = record ?
      this.trimmed(record.offerId, AgentEvidenceMail.TOKEN_MAX) : null;
    const row = offerId ? this.deps.links.get(offerId) : null;
    if (!row) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_UNKNOWN,
        UNKNOWN);
      logger.debug("Leaving AgentEvidenceMail.stored(). None.");
      return refusal;
    }
    const out: StoredLink = { ok: true, link: this.copy(row) };
    logger.debug("Leaving AgentEvidenceMail.stored().");
    return out;
  }

  /**
   * Hands `Mail.send` the addressee's directory username and a path.
   * The token is only in that path. It is not logged, and this does
   * not mint another one. A refusal is the offer's refusal.
   *
   * @param row - the link just stored
   * @param token - the raw token, not written on the row
   * @returns a refusal, or null when the message was queued
   */
  private deliver(row: EvidenceLink, token: string): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.deliver().");
    const username = this.usernameOf(row.addresseeDn);
    if (!username) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_ADDRESSEE,
        NOT_MAILED);
      logger.debug("Leaving AgentEvidenceMail.deliver(). No username.");
      return refusal;
    }
    const minutes = String(Math.round(
      AgentEvidenceMail.LIFETIME_MS / 60000));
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
          expiresMinutes: minutes
        },
        links: {
          link: AgentEvidenceMail.SUBMIT_PATH + '#token=' +
            encodeURIComponent(token)
        },
        via: 'workload evidence',
        actor: username
      });
    } catch (e) {
      // send() does not throw. A stand-in that does is the same
      // refusal, and the caller of offer drops the token.
      logger.debug("Caught in AgentEvidenceMail.deliver(): " +
        ((e && (e as Error).message) || e));
      const refusal = this.refuse(AgentEvidenceMail.CODE_MAIL,
        NOT_MAILED);
      logger.debug("Leaving AgentEvidenceMail.deliver(). Throw.");
      return refusal;
    }
    if (!sent || sent.ok !== true) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_MAIL,
        NOT_MAILED);
      logger.debug("Leaving AgentEvidenceMail.deliver(). Not queued.");
      return refusal;
    }
    logger.debug("Leaving AgentEvidenceMail.deliver().");
    return null;
  }

  /**
   * The uid on the addressee's distinguished name. Anything else,
   * including an address, is not a username `Mail.send` may take.
   *
   * @param dn - the addressee's distinguished name
   * @returns the uid, or ''
   */
  private usernameOf(dn: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.usernameOf().");
    const matched = /^uid=([^,]+)/i.exec(String(dn || '').trim());
    let out = '';
    if (matched && matched[1] && matched[1].indexOf('@') < 0) {
      out = matched[1];
    }
    logger.debug("Leaving AgentEvidenceMail.usernameOf(). " +
      (out ? 'Resolved.' : 'No uid on the distinguished name.'));
    return out;
  }

  /**
   * The link a token opens, whether the token was mailed or revealed.
   *
   * @param token - the raw token
   * @returns the link, or null
   */
  private byToken(token: string): EvidenceLink | null {
    const { log: logger, links } = this.deps;
    logger.debug("Entering AgentEvidenceMail.byToken().");
    const keys = links.keys('token:' + this.hashToken(token));
    const row = keys.length === 1 ? links.get(keys[0]) : null;
    logger.debug("Leaving AgentEvidenceMail.byToken().");
    return row;
  }

  /**
   * The agent a token's link is about, for the door's admission. The
   * link is not spent and nothing else about it is told.
   *
   * @param token - the presented token
   * @returns the agent id, or ''
   */
  agentOfToken(token: unknown): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.agentOfToken().");
    const read = this.tokenOf(token);
    const row = read.kind === 'ok' ? this.byToken(read.value) : null;
    logger.debug("Leaving AgentEvidenceMail.agentOfToken().");
    return row ? row.agentId : '';
  }

  /**
   * Records that a link was used.
   *
   * @param row - the link
   */
  private spend(row: EvidenceLink): void {
    const { log: logger, links } = this.deps;
    logger.debug("Entering AgentEvidenceMail.spend().");
    links.change(row.offerId, function (copy) {
      copy.spent = true;
    });
    logger.debug("Leaving AgentEvidenceMail.spend().");
  }

  /**
   * The real mail channel. Loaded here so a test that replaces `mail`
   * does not have to construct it, and so this file's load does not
   * pull the channel in before a caller has asked to send.
   *
   * @param req - a username, the template, and a path
   * @returns what `Mail.send` answered
   */
  private static sendLink(req: {
    username: string;
    template: string;
    values?: { [key: string]: MailValue };
    links?: { [key: string]: string };
    via?: string;
    actor?: string;
  }): { ok?: boolean } {
    log.debug("Entering AgentEvidenceMail.sendLink().");
    const channel = require('./mail');
    const sent = channel.send(req);
    log.debug("Leaving AgentEvidenceMail.sendLink().");
    return sent;
  }

  /**
   * A refusal. The code is marked and is not an enumerable field.
   *
   * @param code - the operator's code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  refuse(code: string, sentence: string): Refusal {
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
   * What the claim answered. `used` records the spend. `store` does
   * not: the link stays unspent and the submit is still refused.
   * The text in a success is the argument, not a field of the row.
   *
   * @param row - the link the claim was for
   * @param text - the text the submit presented
   * @param claimed - the claim's answer, which does not reject
   * @returns the acceptance, or one sentence
   */
  private afterClaim(row: EvidenceLink, text: string,
      claimed: ClaimAnswer | null): Submitted | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.afterClaim().");
    if (row.expiresAt <= this.deps.now()) {
      const refusal = this.refuse(AgentEvidenceMail.CODE_EXPIRED,
        EXPIRED);
      logger.debug("Leaving AgentEvidenceMail.afterClaim(). Expired.");
      return refusal;
    }
    if (claimed && claimed.ok === true) {
      this.spend(row);
      const out: Submitted = {
        ok: true,
        agentId: row.agentId,
        digest: row.digest,
        text: text,
        addresseeDn: row.addresseeDn,
        addresseeRole: row.addresseeRole,
        realm: row.realm
      };
      logger.debug("Leaving AgentEvidenceMail.afterClaim().");
      return out;
    }
    if (claimed && claimed.reason === 'used') {
      this.spend(row);
      const refusal = this.refuse(AgentEvidenceMail.CODE_SPENT, SPENT);
      logger.debug("Leaving AgentEvidenceMail.afterClaim(). Used.");
      return refusal;
    }
    const refusal = this.refuse(AgentEvidenceMail.CODE_UNCONFIRMED,
      UNCONFIRMED);
    logger.debug("Leaving AgentEvidenceMail.afterClaim(). Store.");
    return refusal;
  }

  /**
   * How long the claim has to cover the rest of the link. The
   * claim's own floor may be longer; the row's expiry is what
   * refuses a submit after the link has ended.
   *
   * @param row - the stored link
   * @returns a lifetime in milliseconds, at least one second
   */
  private ttlOf(row: EvidenceLink): number {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.ttlOf().");
    let ttlMs = Math.floor(row.expiresAt - this.deps.now());
    if (!isFinite(ttlMs) || ttlMs < 1000) {
      ttlMs = 1000;
    }
    logger.debug("Leaving AgentEvidenceMail.ttlOf().");
    return ttlMs;
  }

  /**
   * Room for one more row. At the cap, expired rows go first.
   *
   * @returns true when a row can be stored
   */
  private roomForAnother(): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.roomForAnother().");
    const cap = this.deps.cap;
    if (this.deps.links.size() < cap) {
      logger.debug("Leaving AgentEvidenceMail.roomForAnother().");
      return true;
    }
    this.evictExpired(this.deps.now());
    const open = this.deps.links.size() < cap;
    logger.debug("Leaving AgentEvidenceMail.roomForAnother(). " +
      open);
    return open;
  }

  /**
   * Drops links whose server expiry has passed, spent or not. Asked
   * only when the list is full.
   *
   * @param now - the clock, in milliseconds
   * @returns how many rows were dropped
   */
  private evictExpired(now: number): number {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.evictExpired().");
    const { links } = this.deps;
    const dead = links.all().filter(function (row) {
      return row.expiresAt <= now;
    });
    dead.forEach(function (row) {
      links.remove(row.offerId);
    });
    logger.debug("Leaving AgentEvidenceMail.evictExpired(). " +
      dead.length);
    return dead.length;
  }

  /**
   * True when the body carries an address. The field is refused
   * whether or not it is empty: this module does not take one.
   *
   * @param record - the offer body
   * @returns true when an address field is present
   */
  private addressSupplied(record: Record<string, unknown>): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.addressSupplied().");
    let found = false;
    for (let i = 0; i < ADDRESS_KEYS.length; i++) {
      if (Object.prototype.hasOwnProperty.call(record,
          ADDRESS_KEYS[i])) {
        found = true;
      }
    }
    logger.debug("Leaving AgentEvidenceMail.addressSupplied(). " +
      found);
    return found;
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
   * A SHA-256 hex digest, stored in lowercase. Anything else is
   * missing: a link with no digest is not offered.
   *
   * @param raw - the presented digest
   * @returns the digest, or null
   */
  private digestValue(raw: unknown): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.digestValue().");
    const text = this.trimmed(raw, 64);
    let out: string | null = null;
    if (text && DIGEST_HEX.test(text)) {
      out = text.toLowerCase();
    }
    logger.debug("Leaving AgentEvidenceMail.digestValue().");
    return out;
  }

  /**
   * owner, operator, or administrator. The comparison is exact after
   * trimming. A sponsor, a delegator, or a blank is not one of them.
   *
   * @param raw - the presented role
   * @returns the role, or null
   */
  private roleValue(raw: unknown): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.roleValue().");
    const text = this.trimmed(raw, 32);
    let out: string | null = null;
    if (text === 'owner' || text === 'operator' ||
        text === 'administrator') {
      out = text;
    }
    logger.debug("Leaving AgentEvidenceMail.roleValue().");
    return out;
  }

  /**
   * The presented token, or why it cannot be looked up. The string
   * is not trimmed: a token this module minted has no spaces, and
   * trimming one a caller padded would be a different token. The
   * kind is not the token, so a text of "missing" is still a token.
   *
   * @param raw - the presented token
   * @returns the token, or missing, or long
   */
  private tokenOf(raw: unknown): ReadValue {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.tokenOf().");
    if (typeof raw !== 'string' || raw.length === 0) {
      logger.debug("Leaving AgentEvidenceMail.tokenOf(). Missing.");
      return { kind: 'missing' };
    }
    if (raw.length > AgentEvidenceMail.TOKEN_MAX) {
      logger.debug("Leaving AgentEvidenceMail.tokenOf(). Long.");
      return { kind: 'long' };
    }
    logger.debug("Leaving AgentEvidenceMail.tokenOf().");
    return { kind: 'ok', value: raw };
  }

  /**
   * The evidence text, or why it was refused. A blank is missing. A
   * text over the cap is rejected. The characters are kept as
   * submitted: this is not a stored copy, and it is not trimmed into
   * a different sentence. A text whose words are "missing" is still
   * the text.
   *
   * @param raw - the presented text
   * @returns the text, or missing, or long
   */
  private evidenceText(raw: unknown): ReadValue {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.evidenceText().");
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      logger.debug(
        "Leaving AgentEvidenceMail.evidenceText(). Missing.");
      return { kind: 'missing' };
    }
    if (raw.length > AgentEvidenceMail.TEXT_MAX) {
      logger.debug("Leaving AgentEvidenceMail.evidenceText(). Long.");
      return { kind: 'long' };
    }
    logger.debug("Leaving AgentEvidenceMail.evidenceText().");
    return { kind: 'ok', value: raw };
  }

  /**
   * A trimmed non-empty string within `max`, or null. A number is
   * not coerced into one.
   *
   * @param raw - the presented value
   * @param max - the longest string that is still accepted
   * @returns the string, or null
   */
  private trimmed(raw: unknown, max: number): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.trimmed().");
    let out: string | null = null;
    if (typeof raw === 'string') {
      const text = raw.trim();
      if (text.length > 0 && text.length <= max) {
        out = text;
      }
    }
    logger.debug("Leaving AgentEvidenceMail.trimmed().");
    return out;
  }

  /**
   * The body as a record. An array is not one.
   *
   * @param input - the caller's argument
   * @returns the record, or null
   */
  private recordOf(input: unknown): Record<string, unknown> | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.recordOf().");
    let out: Record<string, unknown> | null = null;
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      out = input as Record<string, unknown>;
    }
    logger.debug("Leaving AgentEvidenceMail.recordOf().");
    return out;
  }

  /**
   * A copy of every field on the row. Extra fields are kept, so a
   * text or a raw token written onto the row is visible.
   *
   * @param row - the stored link
   * @returns the same fields
   */
  private copy(row: EvidenceLink): EvidenceLink {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentEvidenceMail.copy().");
    const source = row as unknown as Record<string, unknown>;
    const out = {} as EvidenceLink;
    const names = Object.keys(source);
    const target = out as unknown as Record<string, unknown>;
    for (let i = 0; i < names.length; i++) {
      target[names[i]] = source[names[i]];
    }
    logger.debug("Leaving AgentEvidenceMail.copy().");
    return out;
  }
}

const evidenceMail = new AgentEvidenceMail(
  AgentEvidenceMail.defaultDeps());

export = evidenceMail;
