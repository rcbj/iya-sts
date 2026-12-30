// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: own_saml_subject.ts
//
// ---------------------------------------------------------------------------
// A SAML 2.0 ASSERTION THIS REALM ISSUED, AS THE SUBJECT OF AN IDENTITY
// ASSERTION (#3513, draft-ietf-oauth-identity-assertion-authz-grant-06
// sections 4.3 and 4.5).
//
// A client that signs people in with SAML holds an assertion and no ID Token.
// The draft lets it exchange that assertion, on one condition the assertion
// cannot meet by itself: its audience is a service provider's entity ID and
// the client that asks is an OAuth client, so the two have to be ONE
// application here. An application entry holds both, and that is the mapping.
//
// THE PERSON IS THE SESSION'S, NEVER THE NameID'S. A NameID may be a username,
// a mail address or a transient value, and a mail address names nobody. The
// assertion's SessionIndex is the sign-on session it was issued in, which has
// to be live and says who signed in, when and how.
//
// An assertion somebody else issued is not one of ours, whatever federation
// relationship it came by: `exchange_assertions.ts` is the door for those.
// ---------------------------------------------------------------------------

import xmlParser = require('../common/xml_parser');
import helpers = require('../common/helpers');
import config = require('../common/config');

type Json = any;

const { log } = helpers;

const ASSERTION_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';

/**
 * Reads this realm's own SAML 2.0 assertions.
 */
class OwnSamlSubject {
  // The text of each element of that name below `root`.
  private static texts(root: Json, name: string): string[] {
    log.debug("Entering OwnSamlSubject.texts(). " + name);
    const found = root.getElementsByTagNameNS(ASSERTION_NS, name);
    const out: string[] = [];
    for (let i = 0; i < found.length; i += 1) {
      out.push(String(found[i].textContent || '').trim());
    }
    log.debug("Leaving OwnSamlSubject.texts(). " + out.length);
    return out;
  }

  // The assertion element, where the document is one and nothing else.
  private static parsed(token: string): { xml: string, root: Json } | null {
    log.debug("Entering OwnSamlSubject.parsed().");
    let out: { xml: string, root: Json } | null = null;
    try {
      const xml = Buffer.from(token, 'base64url').toString('utf8');
      const root: Json = new xmlParser.DOMParser()
        .parseFromString(xml, 'text/xml').documentElement;
      out = root && root.localName === 'Assertion' &&
        root.namespaceURI === ASSERTION_NS ? { xml: xml, root: root } : null;
    } catch (e) {
      log.debug("Caught in OwnSamlSubject.parsed(): " +
                ((e && (e as Error).message) || e));
      out = null;
    }
    log.debug("Leaving OwnSamlSubject.parsed(). " + !!out);
    return out;
  }

  // Whether the assertion's conditions hold now, and its end in seconds.
  private static window(root: Json): { ok: boolean, exp: number } {
    log.debug("Entering OwnSamlSubject.window().");
    const conditions = root.getElementsByTagNameNS(ASSERTION_NS,
                                                   'Conditions')[0];
    const at = function (name: string): number {
      log.debug("Entering at().");
      log.debug("Leaving at().");
      return Date.parse((conditions && conditions.getAttribute(name)) || '');
    };
    const skew = Math.max(0, Number(config.value('oauth2.clockSkewS'))) * 1000;
    const from = at('NotBefore');
    const until = at('NotOnOrAfter');
    const ok = !isNaN(until) && until + skew > Date.now() &&
      (isNaN(from) || from - skew <= Date.now());
    log.debug("Leaving OwnSamlSubject.window(). " + ok);
    return { ok: ok, exp: Math.floor(until / 1000) };
  }

  /**
   * The ID an assertion says it has, which decides only where it is verified.
   *
   * @param token - the base64url assertion, unverified
   * @returns the ID, or ''
   */
  static idOf(token: string): string {
    log.debug("Entering OwnSamlSubject.idOf().");
    const read = OwnSamlSubject.parsed(token);
    log.debug("Leaving OwnSamlSubject.idOf().");
    return read ? String(read.root.getAttribute('ID') || '') : '';
  }

  /**
   * The person an assertion of this realm's was issued about.
   *
   * @param token - the base64url assertion
   * @param clientId - the authenticated client that presents it
   * @param issuer - this realm's SAML entity ID
   * @param sessionOf - answers a live sign-on session by its id, as
   *   `{ username, sub, authTime, acr, amr }`, or null
   * @returns the claims an ID Token of that sign-in would carry, or null
   *   where it is not this client's, not this realm's, or its session is over
   */
  static claims(token: string, clientId: string, issuer: string,
      sessionOf: (id: string) => Json): Json | null {
    log.debug("Entering OwnSamlSubject.claims().");
    const read = OwnSamlSubject.parsed(token);
    const entry = require('../common/applications').forClientId(clientId);
    const entityId = String((entry && entry.fields &&
      [].concat(entry.fields.samlEntityId || [])[0]) || '');
    if (!read || !entityId ||
        !helpers.verifyOwnXml(read.xml, { element: 'Assertion' }).ok) {
      log.debug("Leaving OwnSamlSubject.claims(). Not this realm's.");
      return null;
    }
    const issuers = OwnSamlSubject.texts(read.root, 'Issuer');
    const audiences = OwnSamlSubject.texts(read.root, 'Audience');
    const window = OwnSamlSubject.window(read.root);
    const statement: Json = read.root.getElementsByTagNameNS(ASSERTION_NS,
      'AuthnStatement')[0];
    const sid = String((statement && statement.getAttribute('SessionIndex')) ||
                       '');
    const session = sid ? sessionOf(sid) : null;
    if (issuers.length !== 1 || issuers[0] !== issuer ||
        audiences.length !== 1 || audiences[0] !== entityId || !window.ok ||
        !session || !session.username) {
      log.debug("Leaving OwnSamlSubject.claims(). Not this client's, or " +
                "over.");
      return null;
    }
    // Whose it is, as an ID Token's `azp` says it, and the millisecond it
    // was issued: what it is held to when its client's tokens end (#3426).
    // An assertion that does not say when counts as issued before any end.
    // `saml_audience` is the entity ID it was addressed to, which an end is
    // recorded under too: this entry may hold it since another one ended.
    const issued = Date.parse(read.root.getAttribute('IssueInstant') || '');
    const sub = String(session.sub ||
                       helpers.subjectForName(session.username) || '');
    log.debug("Leaving OwnSamlSubject.claims(). " + !!sub);
    return sub ? { sub: sub, username: session.username, exp: window.exp,
                   azp: clientId, saml_audience: entityId,
                   origin_at: isNaN(issued) ? 0 : issued,
                   auth_time: session.authTime, acr: session.acr,
                   amr: session.amr, sid: sid } : null;
  }
}

export = OwnSamlSubject;
