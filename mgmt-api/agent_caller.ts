// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_caller.ts
//
// ---------------------------------------------------------------------------
// WHO IS CALLING, AS A PERSON OF THIS REALM (#3028).
//
// The agent host and workload-evidence operations compare their caller
// with DNs on a record: the last owner, a link's addressee. The gate
// says who the token's subject is by name and by the realm that issued
// the token. This turns that into the DN of the person, and into
// nothing when the caller is an application, or is somebody of another
// realm: `ada` of the default realm administering `acme` is not acme's
// `ada`.
//
// No route, no state. The request body is never read here.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import realms = require('../common/realms');

/**
 * Resolves a management API caller to a person's DN (#3028).
 */
class AgentCaller {
  /**
   * The caller's DN in the ambient realm's directory.
   *
   * @param caller - the gate's caller, or one built from a token this
   *   service verified: `{ name, kind, realm }`
   * @param agents - the agent register, which resolves a person
   * @returns the DN, or '' when the caller is no person of this realm
   */
  static dnOf(caller: any, agents: any): string {
    helpers.log.debug("Entering AgentCaller.dnOf().");
    const row = caller && typeof caller === 'object' ? caller : {};
    const name = String(row.name || '').trim();
    const here = String(realms.currentId());
    if (!name || row.kind !== 'person' || String(row.realm || '') !== here) {
      helpers.log.debug("Leaving AgentCaller.dnOf(). Nobody here.");
      return '';
    }
    let dn = '';
    try {
      const found = agents.person(name);
      dn = found && found.kind === 'person' ? String(found.dn || '') : '';
    } catch (e) {
      // A directory that cannot be read names nobody, and every caller
      // of this refuses nobody.
      helpers.log.debug("Caught in AgentCaller.dnOf(): " +
        ((e && (e as Error).message) || e));
    }
    helpers.log.debug("Leaving AgentCaller.dnOf().");
    return dn;
  }

  /**
   * Every other party a token names: each `act.sub`, and the agent a
   * delegated token carries. A register refuses an agent among them.
   *
   * An actor whose `iss` is not the token's own issuer was named by
   * somebody else, and is passed with that issuer: its `sub` alone may be
   * the name another platform gave another workload.
   *
   * @param claims - the verified claims
   * @returns the names
   */
  static partiesOf(claims: any): any[] {
    helpers.log.debug("Entering AgentCaller.partiesOf().");
    const out: any[] = [];
    if (claims && typeof claims.sts_agent === 'string') {
      out.push(claims.sts_agent);
    }
    let act = claims && claims.act;
    while (act && typeof act === 'object') {
      const sub = String(act.sub || '');
      out.push(act.iss && act.iss !== claims.iss ?
        { issuer: String(act.iss), subject: sub } : sub);
      act = act.act;
    }
    helpers.log.debug("Leaving AgentCaller.partiesOf(). " + out.length);
    return out;
  }
}

export = AgentCaller;
