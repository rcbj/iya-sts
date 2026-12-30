// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_audit.ts
//
// ---------------------------------------------------------------------------
// THE KAIF AUDIT ENTRY (#3625; draft-lundholm-kaif-00 section 7), kept in the
// `detail` of an ordinary row of the audit log.
//
//   hash = SHA256(prev_hash | ts | action | detail)
//
// `|` IS CONCATENATION, and there is no separator. The first two have one
// length and `detail` begins with a brace, so no two entries give the same
// text. `detail` is hashed as the text that is stored (`entry`), not as JSON
// somebody writes again. The first entry's `prev_hash` is 64 zeros. A reader
// with the rows and no key replays it.
//
// THERE IS A CHAIN PER REALM AND PROCESS, as the log's own keyed one is
// (`common/audit.js`): one for the whole service would make every token wait
// for every other. `prevHash` says which entry is before which.
//
// WHO IS NAMED: the person by this service's subject, never an address; the
// agent by its SPIFFE ID. No token is written, only its `jti`.
//
// A library: it registers no route and holds nothing. The head of the chain
// is the audit log's.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');

const { log } = helpers;

type Json = any;

const FIRST = '0'.repeat(64);

/** The draft's actions, and the audit log's name for each. */
const ACTIONS = Object.freeze({
  DELEGATION_PROVISIONED: 'agent.kaif.provisioned',
  TOKEN_ISSUED: 'agent.kaif.issued',
  TOKEN_REVOKED: 'agent.kaif.revoked'
});

const SUMMARY = Object.freeze({
  DELEGATION_PROVISIONED: 'A KAIF delegation grant was issued.',
  TOKEN_ISSUED: 'A KAIF access token was issued.',
  TOKEN_REVOKED: 'A KAIF grant or access token was revoked.'
});

/** One thing that was done. */
interface Done {
  action: keyof typeof ACTIONS;
  /** Who did it, as the audit log names people. */
  actor: string;
  /** The claims of the grant or access token it was done to. */
  claims: Json;
  /** The agent's SPIFFE ID. */
  agent: string;
}

/**
 * Writes the audit entries of KAIF.
 */
class KaifAudit {
  static readonly FIRST = FIRST;

  /**
   * The hash of one entry.
   *
   * @param prev - the hash of the entry before it, or `FIRST`
   * @param ts - when, as ISO 8601
   * @param action - the draft's action
   * @param detail - the detail's text
   * @returns lower-case hexadecimal
   */
  static hash(prev: string, ts: string, action: string, detail: string):
      string {
    log.debug("Entering KaifAudit.hash().");
    log.debug("Leaving KaifAudit.hash().");
    return stsCrypto.sha256Hex(prev + ts + action + detail);
  }

  /**
   * Records one act, linked to the one before it.
   *
   * @param done - what was done
   * @param audit - the audit log
   */
  static record(done: Done, audit: Json): void {
    log.debug("Entering KaifAudit.record(). " + done.action);
    const claims = done.claims;
    const delegation = String(claims.delegation_id ||
      claims.relationshipId || '');
    const kaif = claims.kaif || {};
    const entry = JSON.stringify({ jti: claims.jti,
      delegation_id: delegation, delegation_depth: kaif.delegation_depth,
      tier: kaif.authorization_tier, exp: claims.exp });
    audit.record({
      category: 'authentication', action: ACTIONS[done.action],
      actor: done.actor, target: done.agent, outcome: 'success',
      summary: SUMMARY[done.action],
      linked: function (head: string): Json {
        const prev = head || FIRST;
        const ts = new Date().toISOString();
        const hash = KaifAudit.hash(prev, ts, done.action, entry);
        return { hash: hash, detail: {
          kaifAction: done.action, entryId: stsCrypto.randomUuid(), ts: ts,
          entry: entry, prevHash: prev, hash: hash, agentId: done.agent,
          humanId: claims.sub, jti: claims.jti, relationshipId: delegation,
          clientId: claims.client_id, scope: claims.scope } };
      }
    });
    log.debug("Leaving KaifAudit.record().");
  }
}

export = KaifAudit;
