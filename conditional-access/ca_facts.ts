// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_facts.ts
//
// ---------------------------------------------------------------------------
// THE FACTS A REAL ISSUANCE IS DECIDED ON, FROM WHAT THIS SERVICE HOLDS
// (#1396).
//
// `CaContext.prepare()` turns a context into the XACML request. Until this
// file the context was whatever the caller of the issuance gate put on its
// question, and no door put most of it there: a policy assigned to a group
// read "the groups are missing" and refused every non-member with
// STS-CA-0007, and "deny outside 10.0.0.0/8" refused every sign-in because
// the address was never known. So the gate's question is turned into the
// context HERE, and every fact is one this service holds:
//
//   subject        the name the door authenticated, its kind, and its
//                  entryUUID from the directory (`helpers.subjectForName()`)
//   groups, roles  READ FROM THE DIRECTORY (`roles.groupsOf()`,
//                  `roles.rolesOf()`), never from the question: a person
//                  the directory knows with no group is a known empty
//                  list, which a group assignment reads as "not a member"
//   address,       WHERE THE PERSON IS: at a browser door the request's
//   country        client address and this sign-in's assessed country; at
//                  a back-channel door (token, refresh, WS-Trust) the
//                  session's latest authentication event's address and its
//                  sign-in's country, never the relying party's server
//                  (`network()` below)
//   risk, device   what the gate already computed for the role PEP
//   session age    from the session's first authentication event; a
//                  session being started is 0 seconds old
//   amr, acr, MFA  the authentication the issuance rests on: the event a
//                  session start carries, or the session's latest
//   federation     that event's authority: federated, and the
//                  relationship, or local; a credential presented at this
//                  door is local
//   delegation     the actor the door verified (an RFC 8693 `act`, a
//                  WS-Trust requester, a Kerberos S4U presenter), or none
//   step-up        `caStepUp`: only a door that can send the browser back
//                  for a factor and ask again says so
//
// What no door supplies stays MISSING, and a condition on it is
// indeterminate: an application's classification and sensitivity, a
// resource, an audience, the identity attributes. `docs/v1.3.x/
// conditional-access.md` lists every signal and the doors that supply it.
//
// A LIBRARY: no route, no store. Its reads are lazy, because the gate is a
// leaf the Kerberos modules load and this runs inside it.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import P = require('./properties');
import CaContext = require('./ca_context');

const log = helpers.log;

type Json = any;

/**
 * Builds the context of one real issuance from the gate's question and
 * what this service holds.
 */
class CaFacts {
  /**
   * The context `CaContext.prepare()` reads.
   *
   * @param asked - the issuance gate's question
   * @param known - what the gate computed: `risk`, `device`
   * @param now - the instant
   * @returns the context, with `subject.uuid` and `scopeKey` set for the
   *   restrictions
   */
  static build(asked: Json, known: Json, now: Date): Json {
    log.debug('Entering CaFacts.build().');
    const q = asked && typeof asked === 'object' ? asked : {};
    const facts = known && typeof known === 'object' ? known : {};
    const subject = CaFacts.subject(q);
    const event = CaFacts.event(q);
    const session = q.session && typeof q.session === 'object' ?
      q.session : null;
    const context: Json = {
      kind: String(q.kind || ''),
      now: now,
      subject: subject,
      application: String(q.application || ''),
      // The entry that answers for a client_id the request presents (#3426),
      // as the gate resolved it.
      applicationEntry: String(q.applicationEntry || ''),
      scopes: Array.isArray(q.scopes) ? q.scopes :
        String(q.scope || '').split(/\s+/).filter(Boolean),
      grant: String(q.grantType || ''),
      caStepUp: q.caStepUp === true,
      browser: q.browser === false ? false : undefined,
      // A workload with nothing assessed has no such signal (`na`); a
      // person with nothing assessed has an unknown one.
      risk: subject.kind !== 'user' && !facts.risk ? undefined :
        CaFacts.risk(facts.risk),
      authentication: CaFacts.authentication(q, event, session, now),
      mfa: CaFacts.mfa(q, event, session),
      network: CaFacts.network(q, subject, event, session, facts.risk),
      federation: CaFacts.federation(q, event, session),
      delegation: CaFacts.delegation(q),
      session: CaFacts.session(q, session, now)
    };
    if (q.protocol) {
      context.protocol = String(q.protocol);
    }
    if (Object.prototype.hasOwnProperty.call(facts, 'device')) {
      context.device = CaFacts.device(facts.device);
    }
    context.sessionId = session ? String(session.id || session.sid || '') : '';
    log.debug('Leaving CaFacts.build().');
    return context;
  }

  // The subject, its entryUUID and its directory groups and roles.
  private static subject(q: Json): Json {
    log.debug('Entering CaFacts.subject().');
    const given = q.subject && typeof q.subject === 'object' ? q.subject : {};
    const kind = String(given.kind || 'user');
    const name = String(given.name || '').trim();
    const out: Json = { kind: kind, name: name, uuid: '' };
    if (!name) {
      log.debug('Leaving CaFacts.subject(). Nobody.');
      return out;
    }
    const roles = CaFacts.lazy('../common/roles');
    if (kind === 'user') {
      const hasResolver = typeof helpers.hasSubjectResolver === 'function' &&
        helpers.hasSubjectResolver();
      const sub = String(helpers.subjectForName(name) || '');
      out.uuid = sub.indexOf('urn:uuid:') === 0 ?
        sub.slice('urn:uuid:'.length) : '';
      // Across a trust (a Kerberos principal of another realm) there is no
      // entry here and so no group here: a known empty list, as the role
      // gate reads it. With no directory in the process at all the groups
      // are not known, and stay missing.
      if (given.crossRealm === true || (hasResolver && !out.uuid)) {
        out.groups = [];
      } else if (hasResolver && roles) {
        out.groups = (roles.groupsOf(name) || []).map(String);
      }
    } else {
      out.groups = [];
    }
    if (roles) {
      out.roles = (roles.rolesOf({
        kind: kind === 'application' ? 'application' : 'user',
        name: name,
        authenticated: given.authenticated !== false,
        crossRealm: given.crossRealm === true,
        sids: Array.isArray(given.sids) ? given.sids : [],
        // The entry whose own roles are held for it (#3426).
        application: String(q.applicationEntry || q.application || '')
      }) || []).map(String);
    }
    log.debug('Leaving CaFacts.subject(). ' + kind);
    return out;
  }

  // The authentication event the issuance rests on: the one a session
  // start carries, or the session's latest.
  private static event(q: Json): Json {
    log.debug('Entering CaFacts.event().');
    const events = q.session && Array.isArray(q.session.events) ?
      q.session.events : [];
    const event = q.authenticationEvent || events[events.length - 1] || null;
    log.debug('Leaving CaFacts.event().');
    return event && typeof event === 'object' ? event : null;
  }

  private static risk(facts: Json): Json {
    log.debug('Entering CaFacts.risk().');
    if (!facts || typeof facts !== 'object' || !facts.level) {
      // None assessed: unknown, which a risk condition reads as missing.
      log.debug('Leaving CaFacts.risk(). None.');
      return null;
    }
    log.debug('Leaving CaFacts.risk().');
    return {
      level: String(facts.level).toLowerCase(),
      score: typeof facts.score === 'number' ? facts.score : undefined,
      signals: Array.isArray(facts.signals) ? facts.signals.map(String) : []
    };
  }

  private static authentication(q: Json, event: Json, session: Json,
                                now: Date): Json {
    log.debug('Entering CaFacts.authentication().');
    const source = q.authentication && typeof q.authentication === 'object' ?
      q.authentication : (event || session);
    if (!source) {
      log.debug('Leaving CaFacts.authentication(). None.');
      return null;
    }
    const at = CaFacts.number(event && event.at) ||
      CaFacts.number(session && session.authTime);
    const out: Json = {
      amr: Array.isArray(source.amr) ? source.amr.map(String) : [],
      acr: String(source.acr || '')
    };
    if (q.kind === 'start-session' && !session) {
      out.freshnessSeconds = 0;
    } else if (at > 0) {
      out.freshnessSeconds = Math.max(0,
        Math.floor(now.getTime() / P.MS_IN_SECOND) - at);
    }
    log.debug('Leaving CaFacts.authentication().');
    return out;
  }

  private static mfa(q: Json, event: Json, session: Json): Json {
    log.debug('Entering CaFacts.mfa().');
    const authority = event && event.authority;
    if (!q.authentication && !event && !session) {
      log.debug('Leaving CaFacts.mfa(). Nothing to read.');
      return null;
    }
    log.debug('Leaving CaFacts.mfa().');
    // `performed` is read off the amr by the context; this names where.
    return {
      origin: authority && authority.kind === 'federation' ? 'upstream' :
        'local'
    };
  }

  // WHERE THE PERSON IS, NOT WHO IS CALLING (#1396 re-review). At a
  // browser door (`BROWSER_KINDS`) the request being answered IS the
  // person's browser, so its address and this sign-in's assessed country
  // are the network. At a back-channel door — a code redeemed or a token
  // refreshed at /oauth2/token, a WS-Trust request — the caller is the
  // relying party's server, and its address says nothing about the
  // person: an "office network only" policy would refuse every
  // redemption from a relying party hosted elsewhere. There the network
  // is the session's: the address of its latest authentication event and
  // the country its sign-in was assessed in, the same place
  // `network.country` always came from. A back-channel issuance with no
  // session behind it is the caller's own when the subject IS the caller
  // (an application's client-credentials grant), and unknown otherwise —
  // a person's WS-Trust token with no sign-in here has no network this
  // service knows, which a network condition reads as missing.
  private static network(q: Json, subject: Json, event: Json,
                         session: Json, risk: Json): Json {
    log.debug('Entering CaFacts.network().');
    const browser = P.BROWSER_KINDS.indexOf(String(q.kind || '')) >= 0;
    const held = (event && event.context && event.context.address) || '';
    const sessionCountry =
      (session && session.risk && session.risk.country) || '';
    let address = '';
    let country = '';
    if (browser) {
      address = CaFacts.requestAddress() || String(held || '');
      country = String((risk && risk.country) || sessionCountry || '');
    } else if (event || session) {
      address = String(held || '');
      country = String(sessionCountry ||
                       (event && event.context && event.context.country) ||
                       '');
    } else if (subject.kind !== 'user') {
      address = CaFacts.requestAddress();
      country = String((risk && risk.country) || '');
    }
    log.debug('Leaving CaFacts.network(). ' +
              (browser ? 'The browser\'s.' : 'The session\'s.'));
    return {
      address: address.replace(/^::ffff:/, ''),
      country: country
    };
  }

  // The address of the request being answered, or empty where there is
  // none (a process with no ambient request, the KDC's own sockets).
  private static requestAddress(): string {
    log.debug('Entering CaFacts.requestAddress().');
    let address = '';
    try {
      const req = require('../common/audit').currentRequest();
      if (req) {
        address = String(require('../common/client_address')
          .clientAddressOf(req) || '');
      }
    } catch (e) {
      // No ambient request in this process: unknown.
      log.debug('Caught in CaFacts.requestAddress(): ' +
                ((e && (e as Error).message) || e));
      address = '';
    }
    if (address === 'unknown') {
      address = '';
    }
    log.debug('Leaving CaFacts.requestAddress(). ' +
              (address ? 'Known.' : 'Unknown.'));
    return address;
  }

  private static federation(q: Json, event: Json, session: Json): Json {
    log.debug('Entering CaFacts.federation().');
    const authority = event && event.authority;
    if (authority && authority.kind === 'federation') {
      log.debug('Leaving CaFacts.federation(). Federated.');
      return { federated: true, idp: String(authority.id || '') };
    }
    if (authority || (!event && !session)) {
      // A local or Kerberos authority, or a credential presented at this
      // door (a grant with no session behind it): not federated.
      log.debug('Leaving CaFacts.federation(). Local.');
      return { federated: false };
    }
    log.debug('Leaving CaFacts.federation(). Unknown.');
    return undefined;
  }

  private static delegation(q: Json): Json {
    log.debug('Entering CaFacts.delegation().');
    const actor = q.actor;
    if (actor === undefined || actor === null || actor === '') {
      log.debug('Leaving CaFacts.delegation(). Not delegated.');
      return { delegated: false };
    }
    const name = typeof actor === 'object' ?
      String(actor.sub || actor.name || '') : String(actor);
    log.debug('Leaving CaFacts.delegation(). Delegated.');
    return { delegated: true, actor: name };
  }

  private static session(q: Json, session: Json, now: Date): Json {
    log.debug('Entering CaFacts.session().');
    if (!session) {
      // A session being started is new. Any other issuance with no
      // session names no session age.
      log.debug('Leaving CaFacts.session(). None.');
      return q.kind === 'start-session' ? { ageSeconds: 0 } : null;
    }
    const events = Array.isArray(session.events) ? session.events : [];
    const first = CaFacts.number(events[0] && events[0].at) ||
      CaFacts.number(session.authTime);
    if (!(first > 0)) {
      log.debug('Leaving CaFacts.session(). Unknown start.');
      return null;
    }
    log.debug('Leaving CaFacts.session().');
    return {
      ageSeconds: Math.max(0,
        Math.floor(now.getTime() / P.MS_IN_SECOND) - first)
    };
  }

  private static device(fact: Json): Json {
    log.debug('Entering CaFacts.device().');
    if (fact === undefined) {
      log.debug('Leaving CaFacts.device(). Deferred.');
      return undefined;
    }
    if (!fact) {
      log.debug('Leaving CaFacts.device(). None.');
      return null;
    }
    const compliance = String(fact.compliance || '');
    log.debug('Leaving CaFacts.device().');
    return {
      registered: true,
      compliant: compliance === 'compliant' ? true :
        (compliance === 'non-compliant' ? false : undefined),
      platform: String(fact.platform || '')
    };
  }

  /**
   * The names an application goes by in one decision (#3426): the identifier
   * of the entry the roles and credentials are read from, and the client_id
   * the request presented where that entry lists it.
   *
   * `own` leaves out a client_id that is another entry's identifier:
   * `CaCompile` counts it only towards refusing. A registry that cannot be
   * read throws, and the decision is then a fault.
   *
   * @param context - from `build()`, or a simulation's context
   * @returns `{ identifier, presented, all, own }`
   */
  static applicationNames(context: Json): Json {
    log.debug('Entering CaFacts.applicationNames().');
    const given = context && context.application;
    const presented = String((given && typeof given === 'object' ?
      given.id || given.clientId || given.client_id : given) || '').trim();
    const applications = presented ?
      CaFacts.lazy('../common/applications') : null;
    const hypothetical = !!context && context.hypothetical === true;
    let identifier = hypothetical ? presented :
      String((context && context.applicationEntry) || '') || presented;
    if (applications && hypothetical &&
        CaFacts.namesClient(context, presented, applications)) {
      identifier = String(applications.clientIdentifierOf(presented));
    }
    const all = [identifier];
    const own = [identifier];
    if (applications && identifier !== presented) {
      const entry = applications.get(identifier);
      const listed = [].concat(((entry && entry.fields) || {})
        .oauthClientId || []).map(String);
      if (listed.indexOf(presented) >= 0) {
        all.push(presented);
        if (!applications.get(presented)) {
          own.push(presented);
        }
      }
    }
    log.debug('Leaving CaFacts.applicationNames(). ' + all.length);
    return { identifier: identifier, presented: presented,
             all: all, own: own };
  }

  // Whether a simulation's application is a client_id, as an issuance's door
  // says it: by the protocol the context names or its kind belongs to; with
  // neither, where no entry has that identifier.
  private static namesClient(context: Json, name: string,
                             applications: Json): boolean {
    log.debug('Entering CaFacts.namesClient().');
    const protocol = String(context.protocol ||
      CaContext.protocolOf(context.kind) || '');
    const out = protocol ? /^(oauth|openid|uma)/i.test(protocol) :
      !applications.get(name);
    log.debug('Leaving CaFacts.namesClient(). ' + out);
    return out;
  }

  private static number(value: unknown): number {
    log.debug('Entering CaFacts.number().');
    const n = Number(value);
    log.debug('Leaving CaFacts.number().');
    return isFinite(n) ? n : 0;
  }

  private static lazy(path: string): Json {
    log.debug('Entering CaFacts.lazy().');
    let found: Json = null;
    try {
      found = require(path);
    } catch (e) {
      // A process without the module has none of its facts.
      log.debug('Caught in CaFacts.lazy(): ' +
                ((e && (e as Error).message) || e));
      found = null;
    }
    log.debug('Leaving CaFacts.lazy().');
    return found;
  }
}

export = CaFacts;
