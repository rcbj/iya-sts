// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: token_party.ts
//
// ===========================================================================
// WHO A TOKEN IS ABOUT, AND OF WHAT KIND (#3028).
//
// A person and an application may have the same name, and a delegation is
// made by one of the two. So the delegator an agent's token is issued for is
// the KIND of party that was authenticated, with its name, and never a name
// looked up on its own. Every door that chooses a delegation asks here.
//
//   * An access token of a person carries `username`, or a `urn:uuid:`
//     subject. A client's own token carries neither: its `sub` is the client
//     id, or `urn:sts:client:<id>`.
//   * A GNAP token's record carries `username` for a resource owner, and
//     `instanceId` alone for a client that asked for itself. One derived
//     from such a token has an `act`, and its `instanceId` is whoever
//     derived it, so it is about nobody here.
//   * A SAML assertion and a WS-Security username say only a name. `named()`
//     answers for one only when the realm holds one party of that name.
//
// It decides nothing. A party the realm does not hold is '' and a caller
// with no delegator has no delegation. A directory that cannot be read
// throws, and the caller refuses.
// ===========================================================================

import bunyan = require('bunyan');

const log: any = bunyan.createLogger({ name: 'token_party',
  level: (process.env.STS_LOG_LEVEL || 'info') as any });

interface Party {
  kind: 'person' | 'application' | '';
  name: string;
}

const CLIENT = 'urn:sts:client:';

/**
 * The party a token is about, and its directory entry.
 */
class TokenParty {
  /**
   * The kind and the name a token's own claims give.
   *
   * @param claims - a token's claims, or a stored GNAP token
   * @returns the party, its kind '' when the token names none
   */
  static of(claims: Record<string, unknown>): Party {
    log.debug("Entering TokenParty.of().");
    const said = claims || {};
    const sub = String(said.sub || '').trim();
    const username = String(said.username || '').trim();
    let out: Party = { kind: '', name: '' };
    if (sub.toLowerCase().indexOf(CLIENT) === 0) {
      out = { kind: 'application', name: sub.slice(CLIENT.length) };
    } else if (username) {
      out = { kind: 'person', name: username };
    } else if (/^urn:uuid:/i.test(sub)) {
      out = { kind: 'person',
        name: String(require('./helpers').nameForSubject(sub) || '') };
    } else if (sub || (said.instanceId && !said.act)) {
      out = { kind: 'application', name: sub || String(said.instanceId) };
    }
    log.debug("Leaving TokenParty.of(). " + (out.kind || 'Nobody.'));
    return out;
  }

  /**
   * The distinguished name of a party, looked up among its own kind only.
   *
   * @param party - the kind and the name
   * @returns the entry's name, or '' when the realm holds none
   */
  static dnOf(party: { kind: string, name: string }): string {
    log.debug("Entering TokenParty.dnOf().");
    const name = String((party && party.name) || '').trim();
    let dn = '';
    if (name && party.kind === 'person') {
      const found = require('./agents').person(name);
      dn = found && found.kind === 'person' ? String(found.dn || '') : '';
    } else if (name && party.kind === 'application') {
      const applications = require('./applications');
      const app = name.indexOf('=') > 0 && name.indexOf(',') > 0
        ? { dn: require('./agents').applicationDn(name) }
        : applications.forClientId(name) || applications.get(name);
      dn = String((app && app.dn) || '');
    }
    log.debug("Leaving TokenParty.dnOf(). " + (dn ? 'Found.' : 'None.'));
    return dn;
  }

  /**
   * The entry a name alone means: the one party of that name. A name both a
   * person and an application have means neither.
   *
   * @param name - the name
   * @returns the entry's distinguished name, or ''
   */
  static named(name: string): string {
    log.debug("Entering TokenParty.named().");
    const person = TokenParty.dnOf({ kind: 'person', name: name });
    const application = TokenParty.dnOf({ kind: 'application', name: name });
    const out = person && application ? '' : person || application;
    log.debug("Leaving TokenParty.named(). " + (out ? 'One.' : 'None.'));
    return out;
  }
}

export = TokenParty;
