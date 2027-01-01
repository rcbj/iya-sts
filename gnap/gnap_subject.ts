// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_subject.ts
//
// ---------------------------------------------------------------------------
// WHO THE RESOURCE OWNER IS, IN BOTH DIRECTIONS.
//
// OUT (RFC 9635 section 3.4): a grant response may carry Subject Identifiers
// (RFC 9493) and ASSERTIONS about the RO — an OpenID Connect ID Token or a SAML
// 2.0 assertion (section 3.4.1). IN (section 2.4): a client may tell the AS who
// it thinks the end user is, by sub_ids, by assertions, or by an opaque user
// reference the AS handed out earlier (section 2.4.1).
//
// **NEITHER DIRECTION HAS A BUILDER OF ITS OWN HERE.** The ID Token is
// `oauth2.idToken()` and the SAML assertion is `saml2.buildSamlAssertion()`,
// because a GNAP assertion and an OIDC one from the same realm must say the
// same things about the same person — claim layers, persona values in
// development, the directory's facts in product — and a second builder would
// be the second answer that starts disagreeing the day either grows a claim.
// Verification of an inbound assertion is the same argument read backwards:
// `common/crypto.js` checks the JWS and the XML signature, against this realm's
// own certificate.
//
// ---------------------------------------------------------------------------
// WHICH ASSERTIONS AN INBOUND `user` MAY CARRY.
//
// Section 2.4: assertions "SHOULD be validated", and section 11.30 lists why.
// This AS accepts the ones IT ISSUED — an ID Token or SAML assertion signed
// with this realm's own key — and nothing else, which is section 2.4's own
// worked example ("an AS acting as an identity provider could expect that
// assertions being presented using this mechanism were issued by the AS to the
// client software"). A foreign IdP's assertion would need a federation
// relationship to verify, and `federation/` is the one feature here that
// refuses by default for exactly that reason; GNAP does not get a side door
// around it.
//
// Sub_ids are HINTS and never authoritative (section 2.4: "MUST NOT be taken
// as authoritative statements"). They pre-fill the sign-in screen and they are
// compared with the person who actually signs in — a mismatch is
// `unknown_user` (section 2.4) — and that is all they are allowed to do.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GnapSubject` takes `helpers`, the service's signing identity
// (`STS`), `common/crypto.js`, the error-code table, the settings, the GNAP
// store and a LOADER for each module it requires lazily through its
// constructor. The module still exports its old names as FACADES forwarding to
// the instance the composition root builds (#50, R2), for the unconverted
// modules that require it. A process that loads this module without the root
// builds a default instance when the module loads.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
import InstanceSlot = require('../common/instance_slot');
import stsCrypto = require('../common/crypto');
import xmldom = require('../common/xml_parser');
import errorCodes = require('../common/error_codes');
import config = require('../common/config');
import realms = require('../common/realms');
import store = require('./gnap_store');

interface GnapSubjectDeps {
  // `helpers` itself: its members are read at call time, as they were.
  helpers: any;
  STS: { certPem: string };
  stsCrypto: any;
  errorCodes: { mark<T>(target: T, code: string): T };
  config: { value(key: string): unknown };
  store: any;
  loadPersonAttributes(): any;
  loadClaimAttributes(): any;
  loadOauth2(): any;
  loadSaml2(): any;
  loadAuthn(): any;
  // `oauth-oidc/pairwise_subjects.ts` (#432 phase 7): the per-client opaque
  // identifier and the `sub` a client is told, by OIDC Core section 8's
  // model. Lazily, as the other two OAuth modules are.
  loadPairwise(): any;
}

// What a resolution answers.
interface Resolution {
  ok: boolean;
  username?: string | null;
  verified?: boolean;
  // RFC 8693 section 4.4's `may_act`, off a VERIFIED assertion that carried
  // one (#432): the subject's own statement of who may act for them, which
  // the delegation policy reads when a client is issued tokens for them with
  // nobody asked. Null when no verified assertion carried one.
  mayAct?: any;
  // The clients the verified ID Tokens descend from (#3426,
  // `oauth-oidc/token_origins.ts`): the grant ends with any of them.
  originClients?: any[];
  errorCode?: string;
  why?: string;
  gnapError?: string;
}

// What this AS can produce, in section 9's discovery order. `did` is absent
// on purpose: a person here has a DID only when a wallet linked one, and a
// format advertised for everybody that most people cannot be named in is a
// capability the discovery document would be overstating.
const SUB_ID_FORMATS_SUPPORTED = ['opaque', 'iss_sub', 'email', 'account',
                                  'uri', 'phone_number',
                                  'aliases'];
const ASSERTION_FORMATS_SUPPORTED = ['id_token', 'saml2'];

/**
 * Who the GNAP resource owner is, in both directions: Subject Identifiers and
 * assertions about them out (RFC 9635 section 3.4), and a client's `user` in
 * (section 2.4).
 *
 * It builds no token of its own: the ID Token is `oauth2`'s and the SAML
 * assertion `saml2`'s.
 */
class GnapSubject {
  /**
   * The Subject Identifier formats (RFC 9493) this AS can produce.
   */
  static readonly SUB_ID_FORMATS_SUPPORTED = SUB_ID_FORMATS_SUPPORTED;
  /**
   * The assertion formats this AS can produce about a resource owner.
   */
  static readonly ASSERTION_FORMATS_SUPPORTED = ASSERTION_FORMATS_SUPPORTED;

  /**
   * Builds the subject reader from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: GnapSubjectDeps) {
    deps.helpers.log.debug("Entering GnapSubject.constructor().");
    deps.helpers.log.debug("Leaving GnapSubject.constructor().");
  }

  // The logger, read off `helpers` at each use. Read at the top of every
  // method, so no Entering/Leaving pair — the hot-path exception, stated as
  // it requires.
  private get log() {
    return this.deps.helpers.log;
  }

  private refusal(code: string, why: string, gnapError?: string): Resolution {
    const { log } = this;
    const { errorCodes } = this.deps;
    log.debug("Entering GnapSubject.refusal().");
    const out = { ok: false, errorCode: code, why: why,
                  gnapError: gnapError || 'unknown_user' };
    log.debug("Leaving GnapSubject.refusal().");
    return errorCodes.mark(out, code);
  }

  /**
   * Normalises a username: trimmed and lower-cased.
   *
   * @param name - the name
   * @returns the normalised name
   */
  normaliseName(name: unknown): string {
    const { log } = this;
    log.debug("Entering GnapSubject.normaliseName().");
    log.debug("Leaving GnapSubject.normaliseName().");
    return String(name || '').trim().toLowerCase();
  }

  // -------------------------------------------------------------------------
  // THE OPAQUE IDENTIFIER, and why it doubles as a user reference.
  //
  // **PER CLIENT OR SECTOR SINCE #432 PHASE 7 (2026-10-03).** It was stable
  // per person PER REALM — one HMAC under a realm-derived key — so every
  // client instance was handed the same value for a person and any two could
  // correlate them by it. It is now `pairwise_subjects.ts`'s
  // `gnapOpaqueFor()`: stable for one client (or one registered sector) and
  // different for every other, OIDC Core section 8's model, which that file
  // argues. Section 3.4's "SHOULD uniquely identify the RO at the AS" holds
  // per client, and its "SHOULD NOT reuse Subject Identifiers for multiple
  // different ROs" holds as before, because the input is still the person's
  // stable subject.
  //
  // Section 2.4.1 names this exact value as the way a client obtains a USER
  // REFERENCE, so it is recorded in the reference store the moment it is
  // issued — WITH THE CLIENT AND SECTOR IT WAS ISSUED TO. Presenting it back
  // as `user` resolves only for that client (or a client of the same
  // registered sector, which derives the same value); from any other client
  // it is `unknown_user`, exactly as a value this AS never issued is, because
  // a reference that resolved anywhere would be the correlation handle the
  // per-client derivation exists to remove. No migration: a reference
  // recorded before this change carries no client and resolves for nobody
  // (installs are rebuilt).
  // -------------------------------------------------------------------------
  //
  // **OVER THE PERSON'S STABLE SUBJECT WHERE THERE IS ONE (2026-09-14)**, and
  // the name only where the directory holds nobody. An identifier derived from
  // the name changed on a rename, and a person deleted and re-created under
  // the name was given the old person's — section 3.4's "SHOULD NOT reuse"
  // broken by a directory edit. The reference records the subject, so
  // presenting it back names whoever that entry is called now, and nobody once
  // the entry is gone.
  /**
   * Returns the opaque Subject Identifier a client instance is told for a
   * person — per client or registered sector (`pairwise_subjects.ts`),
   * derived over their stable subject where there is one — and records it in
   * the reference store, with the client and sector, so that presenting it
   * back as `user` resolves for that client only (section 2.4.1).
   *
   * @param username - the person
   * @param clientId - the client instance's application identifier
   * @returns the opaque identifier
   */
  opaqueIdFor(username: string, clientId: string): string {
    const { log } = this;
    const { helpers, store, loadPairwise } = this.deps;
    log.debug("Entering GnapSubject.opaqueIdFor(). client=" + clientId);
    const subject = helpers.subjectForName(username);
    const made = loadPairwise().gnapOpaqueFor(
        String(clientId || ''), subject || this.normaliseName(username));
    const row: Record<string, string> = {
      username: this.normaliseName(username),
      client: String(clientId || ''),
      sector: made.sector
    };
    if (subject) {
      row.sub = subject;
    }
    store.putUserRef(made.id, row);
    log.debug("Leaving GnapSubject.opaqueIdFor().");
    return made.id;
  }

  // A recorded reference is usable only by the client it was issued to, or
  // by a client of the same registered sector — the one that derives the
  // same value (the header of opaqueIdFor()).
  private refIsForClient(row: any, clientId: unknown): boolean {
    const { log } = this;
    const { loadPairwise } = this.deps;
    log.debug("Entering GnapSubject.refIsForClient().");
    const client = String(clientId || '');
    if (!row || !row.client || !client) {
      log.debug("Leaving GnapSubject.refIsForClient(). No client to match.");
      return false;
    }
    if (row.client === client) {
      log.debug("Leaving GnapSubject.refIsForClient(). The same client.");
      return true;
    }
    const shared = /^sector:/.test(String(row.sector || '')) &&
      loadPairwise().gnapSectorOf(client) === row.sector;
    log.debug("Leaving GnapSubject.refIsForClient(). sector=" + shared);
    return shared;
  }

  // The facts the directory holds about a person, for the formats that need
  // one.
  private factsFor(username: string) {
    const { log } = this;
    const { helpers, loadPersonAttributes, loadClaimAttributes } = this.deps;
    log.debug("Entering GnapSubject.factsFor().");
    let person = helpers.userFor(username);
    try {
      person = loadPersonAttributes().personFor(person);
    } catch (e) {
      log.debug("Caught in GnapSubject.factsFor(): " +
                ((e && e.message) || e));
      // No directory in this process (an in-process test). The formats that
      // need a fact are omitted, which is the product-mode answer for a fact
      // nobody holds.
      log.debug("factsFor(): the directory could not be read: " + e.message);
    }
    let phone = null;
    try {
      // BY NAME ON PURPOSE (#1579): these are the claim catalogue's values,
      // which an attribute source may supply as well as the entry, keyed by
      // the attribute the catalogue maps; a concept reads only the entry.
      const byLdap = loadClaimAttributes().catalogueValuesFor(
          username).byLdap || {};
      const item = byLdap.telephonenumber || byLdap.mobile || null;
      if (item && item.value &&
          /^\+[1-9][0-9]{1,14}$/.test(
              String(item.value).replace(/[\s-]/g, ''))) {
        phone = String(item.value).replace(/[\s-]/g, '');
      }
    } catch (e) {
      log.debug("Caught in GnapSubject.factsFor(): " +
                ((e && e.message) || e));
      // Same as above: no directory, no telephone number.
      log.debug("factsFor(): no telephone number could be read: " +
                e.message);
    }
    log.debug("Leaving GnapSubject.factsFor().");
    return { person: person, email: person.email || null, phone: phone };
  }

  // -------------------------------------------------------------------------
  // SUB_IDS FOR THE REQUESTED FORMATS (section 3.4). A format this AS cannot
  // produce for this person is omitted rather than invented, and an
  // unrequested one is never sent: the client asked for specific formats and
  // "the AS MAY return the RO's information in its response as requested".
  // -------------------------------------------------------------------------
  /**
   * Returns Subject Identifiers for a person in the requested formats; a format
   * this AS cannot produce for them is omitted, never invented.
   *
   * @param username - the person
   * @param formats - the requested formats
   * @param ctx - the grant's context: `{ issuer, client, sessionId }`, the
   *   client being the instance the identifiers are released to
   * @returns the Subject Identifiers
   */
  subIdsFor(username: string, formats: string[], ctx?: any): any[] {
    const { log } = this;
    const self = this;
    log.debug("Entering GnapSubject.subIdsFor(). formats=" +
              (formats || []).join(','));
    const context = ctx || {};
    const facts = this.factsFor(username);
    const host = (function () {
      try {
        return new URL(context.issuer).host;
      } catch (e) {
        log.debug("Caught in a callback in GnapSubject.subIdsFor(): " +
                  ((e && e.message) || e));
        // No issuer URL to take a host from; the account format is then
        // omitted.
        return '';
      }
    }());
    // -----------------------------------------------------------------------
    // THE `sub` OF `iss_sub` IS THE ONE THIS CLIENT'S ID TOKEN CARRIES (#432
    // phase 7). `oauth2.idToken()` — the `id_token` assertion beside it —
    // maps the person's public subject through the client's registered
    // `subject_type` (public, pairwise per sector, ephemeral), and an
    // `iss_sub` that named the public subject beside a pairwise ID Token
    // would hand the client the correlation handle the ID Token withholds.
    // A pairwise client with no sector is told no `iss_sub` (and no `uri`),
    // rather than a public one it registered not to be given.
    // -----------------------------------------------------------------------
    const clientSub = (function () {
      if (!context.client) {
        return facts.person.sub || null;
      }
      try {
        return self.deps.loadPairwise().subjectFor(context.client,
                                                   facts.person.sub,
                                                   context.sessionId) ||
               null;
      } catch (e) {
        log.debug("Caught in a callback in GnapSubject.subIdsFor(): " +
                  ((e && e.message) || e));
        // A pairwise client with no sector (pairwise_subjects.ts refuses to
        // pick one): no `iss_sub` and no `uri` for it.
        return null;
      }
    }());
    const made = {
      opaque: function () {
        log.debug("Entering opaque().");
        log.debug("Leaving opaque().");
        return { format: 'opaque',
                 id: self.opaqueIdFor(username, context.client) };
      },
      iss_sub: function () {
        log.debug("Entering iss_sub().");
        log.debug("Leaving iss_sub().");
        return clientSub ? { format: 'iss_sub', iss: context.issuer,
                             sub: clientSub } : null;
      },
      email: function () {
        log.debug("Entering email().");
        log.debug("Leaving email().");
        return facts.email ? { format: 'email', email: facts.email } : null;
      },
      account: function () {
        log.debug("Entering account().");
        log.debug("Leaving account().");
        return host ?
               { format: 'account',
                 uri: 'acct:' + self.normaliseName(username) + '@' + host } :
               null;
      },
      uri: function () {
        log.debug("Entering uri().");
        log.debug("Leaving uri().");
        // The PUBLIC subject, so only for a client told the public `sub`:
        // handed to a pairwise or ephemeral client it would undo what its
        // `iss_sub` withholds.
        return clientSub && clientSub === facts.person.sub
          ? { format: 'uri', uri: facts.person.sub } : null;
      },
      phone_number: function () {
        log.debug("Entering phone_number().");
        log.debug("Leaving phone_number().");
        return facts.phone ?
               { format: 'phone_number', phone_number: facts.phone } : null;
      }
    };
    const out = [];
    (formats || []).forEach(function (format) {
      if (format === 'aliases') {
        const identifiers = ['opaque', 'iss_sub', 'email'].map(
            function (name) {
          return made[name]();
        }).filter(Boolean);
        out.push({ format: 'aliases', identifiers: identifiers });
        return;
      }
      if (Object.prototype.hasOwnProperty.call(made, format)) {
        const one = made[format]();
        if (one) {
          out.push(one);
        }
      }
    });
    log.debug("Leaving GnapSubject.subIdsFor(). " + out.length +
              " identifier(s).");
    return out;
  }

  // -------------------------------------------------------------------------
  // ASSERTIONS (section 3.4.1). `ctx.oauthBase` is the realm's OAuth issuer
  // base (the ID Token's `iss`); `ctx.instanceId` is the audience, because
  // section 2.4's example makes the CLIENT the audience of an assertion about
  // its user.
  // -------------------------------------------------------------------------
  /**
   * Returns assertions about a person in the requested formats (section 3.4.1),
   * with the client instance as their audience.
   *
   * @param username - the person
   * @param formats - the requested assertion formats
   * @param ctx - `{ oauthBase, instanceId }`: the realm's issuer base and the
   *   audience
   * @returns the assertions
   */
  async assertionsFor(username: string, formats: string[],
                      ctx?: any): Promise<any[]> {
    const { log } = this;
    const { config, loadOauth2, loadSaml2 } = this.deps;
    log.debug("Entering GnapSubject.assertionsFor(). formats=" +
              (formats || []).join(','));
    const context = ctx || {};
    const out = [];
    for (let i = 0; i < (formats || []).length; i++) {
      const format = formats[i];
      if (format === 'id_token') {
        const oauth2 = loadOauth2();
        const value = await oauth2.idToken(context.oauthBase, {
          username: this.normaliseName(username),
          client_id: context.instanceId,
          auth_time: context.authTime, amr: context.amr, acr: context.acr,
          session_id: context.sessionId, grant: 'gnap', set_id: context.setId,
          // Conditional access's cap on the `exp` (`releaseSubject()`).
          caRestrictions: context.idTokenRestrictions || null
        });
        // '' where the subject is no person (`aboutPerson()`, #3705).
        if (value) {
          out.push({ format: 'id_token', value: value });
        }
      } else if (format === 'saml2') {
        const saml2 = loadSaml2();
        const lifetime = Math.max(1,
                                  Math.round((Number(
                                      config.value(
                                          'gnap.accessTokenLifetimeS')) ||
                                              3600) / 60));
        // Signed off the event loop where the realm's XML key is in the HSM
        // (#1955 P8 follow-up); a software key signs the same bytes in place.
        const xml = await saml2.buildSamlAssertionAsync(
          this.normaliseName(username), context.instanceId, lifetime, {
            issuer: context.issuer,
            sessionIndex: context.sessionId || undefined
          });
        // Section 3.4.1: "encoded as a single base64url string with no
        // padding".
        out.push({ format: 'saml2',
                   value: Buffer.from(xml, 'utf8').toString('base64url') });
      }
    }
    log.debug("Leaving GnapSubject.assertionsFor(). " + out.length +
              " assertion(s).");
    return out;
  }

  // -------------------------------------------------------------------------
  // AN INBOUND `user` (section 2.4), resolved to a username.
  //
  // Answers `{ ok:true, username, verified }`: `verified` is true only when an
  // ASSERTION this realm signed named the person, which is the one case
  // section 2.4 allows an AS to skip interaction on. A hint alone resolves
  // with `verified: false`. Nothing resolvable is `{ ok:true, username: null
  // }` — an unrecognisable sub_id is a hint that did not help, not an error;
  // an unrecognised REFERENCE is `unknown_user` (section 2.4.1 says MUST).
  // -------------------------------------------------------------------------
  /**
   * Resolves an inbound `user` (section 2.4) to a username.
   *
   * `verified` is true only when an assertion this realm signed named the
   * person; an unresolvable sub_id is a hint that did not help, and an unknown
   * reference is `unknown_user`.
   *
   * @param user - the `user` member of the grant request
   * @param ctx - the grant's context: `{ issuer, oauthIssuer, client,
   *   clientNames }`, the client being the instance presenting it — a user
   *   reference resolves only for the client it was issued to, and an
   *   assertion only when one of `clientNames` is its audience
   * @returns `{ ok: true, username, verified }` (username null when nothing
   *   resolved), or a refusal
   */
  resolveUser(user: any, ctx?: any): Resolution {
    const { log } = this;
    const { store } = this.deps;
    const self = this;
    log.debug("Entering GnapSubject.resolveUser().");
    const context = ctx || {};
    if (!user) {
      log.debug("Leaving GnapSubject.resolveUser(). No user member.");
      return { ok: true, username: null, verified: false };
    }
    if (user.reference) {
      const row = store.userByRef(user.reference);
      // Only the client it was issued to (or one of the same registered
      // sector) may present it; anybody else is told what a value this AS
      // never issued is told (opaqueIdFor()'s header).
      const referenced = this.refIsForClient(row, context.client)
        ? this.nameOfUserRef(row) : null;
      if (!referenced) {
        log.debug("Leaving GnapSubject.resolveUser(). Unknown reference.");
        return this.refusal('STS-GNAP-0070', 'the user reference is not one ' +
                            'this authorization server issued (RFC 9635 ' +
                            'section 2.4.1).');
      }
      log.debug("Leaving GnapSubject.resolveUser(). By reference.");
      return { ok: true, username: referenced, verified: false };
    }
    const named = [];
    let verified = false;
    let mayAct = null;
    let elsewhere = false;
    let unproved = false;
    let hinted = false;
    let unread = false;
    const originSources: any[] = [];
    (user.assertions || []).forEach(function (assertion) {
      const name = self.usernameFromAssertion(assertion, context);
      if (name.ok) {
        named.push(name.username);
        verified = verified || !name.hint;
        hinted = hinted || !!name.hint;
        if (name.claims) {
          originSources.push({ claims: name.claims, kind: 'id_token' });
        }
        if (!mayAct && name.mayAct) {
          mayAct = name.mayAct;
        }
      } else if (name.audience) {
        elsewhere = true;
      } else if (name.unproved) {
        unproved = true;
      } else if (name.unread) {
        unread = true;
      }
    });
    const assertionProblems = (user.assertions || []).length && !verified &&
      !hinted;
    if (unread) {
      log.debug("Leaving GnapSubject.resolveUser(). Nobody could be read.");
      return Object.assign(this.refusal('STS-GNAP-0914', 'whom the user ' +
        'assertion names could not be read just now; try again shortly.',
        'request_denied'), {
        status: HttpStatus.SERVICE_UNAVAILABLE });
    }
    if (assertionProblems && elsewhere) {
      // SECTION 11.13 (#497): an assertion this realm issued to ANOTHER
      // client, presented by this one, is a captured assertion — exactly
      // how an end user is impersonated. Its own code, so an operator can
      // tell a stolen assertion from a forged or expired one.
      log.debug("Leaving GnapSubject.resolveUser(). An assertion for " +
                "another client.");
      return this.refusal('STS-GNAP-0073', 'the user assertion was issued ' +
                          'to another client, and only the client it was ' +
                          'issued to may present it (RFC 9635 sections 2.4 ' +
                          'and 11.13).');
    }
    if (assertionProblems && unproved) {
      log.debug("Leaving GnapSubject.resolveUser(). An assertion bound to " +
                "another key.");
      return this.refusal('STS-GNAP-0074', 'the user assertion is bound to ' +
                          'a key (cnf.jwk, OpenID Connect Key Binding) that ' +
                          'did not sign this request.');
    }
    if (assertionProblems) {
      log.debug("Leaving GnapSubject.resolveUser(). No assertion verified.");
      return this.refusal('STS-GNAP-0071', 'none of the presented user ' +
                          'assertions is one this authorization server ' +
                          'issued and can verify (RFC 9635 sections 2.4 ' +
                          'and 11.30).');
    }
    (user.subIds || []).forEach(function (subId) {
      const name = self.usernameFromSubId(subId, context);
      if (name) {
        named.push(name);
      }
    });
    const distinct = named.filter(function (value, index) {
      return named.indexOf(value) === index;
    });
    if (distinct.length > 1) {
      // Section 2.2: "All identifiers in the sub_ids array MUST identify the
      // same subject" — and the same is true of assertions beside them.
      log.debug("Leaving GnapSubject.resolveUser(). Identifiers name " +
                "different people.");
      return this.refusal('STS-GNAP-0072', 'the user identifiers and ' +
                          'assertions name more than one person (RFC 9635 ' +
                          'section 2.2).', 'invalid_request');
    }
    // WHAT THE GRANT DESCENDS FROM (#3426): a verified ID Token is another
    // client's word about the person, and the grant ends with that client.
    const originClients = require('../oauth-oidc/token_origins').from(
      originSources, require('../common/admin_stats'));
    if (!originClients) {
      log.debug("Leaving GnapSubject.resolveUser(). Too many clients.");
      return this.refusal('STS-OAUTH-1063', 'the user assertions descend ' +
                          'from more clients than a grant made from them ' +
                          'may.', 'invalid_request');
    }
    log.debug("Leaving GnapSubject.resolveUser(). username=" +
        (distinct[0] || '(none)') + ", " +
        "verified=" + verified);
    return { ok: true, username: distinct[0] || null, verified: verified,
             mayAct: mayAct, originClients: originClients };
  }

  // The name a recorded user reference's person has NOW: through its subject
  // where one was recorded — null once that entry is gone — and the recorded
  // name otherwise.
  private nameOfUserRef(row: any): string | null {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapSubject.nameOfUserRef().");
    if (!row) {
      log.debug("Leaving GnapSubject.nameOfUserRef(). No reference.");
      return null;
    }
    if (!row.sub) {
      log.debug("Leaving GnapSubject.nameOfUserRef(). By name.");
      return row.username;
    }
    const named = helpers.nameForSubject(row.sub);
    log.debug("Leaving GnapSubject.nameOfUserRef(). " +
              (named ? 'By subject.' : 'Gone.'));
    return named ? this.normaliseName(named) : null;
  }

  private usernameFromSubId(subId: any, ctx: any): string | null {
    const { log } = this;
    const { helpers, store } = this.deps;
    log.debug("Entering GnapSubject.usernameFromSubId().");
    if (!subId) {
      log.debug("Leaving GnapSubject.usernameFromSubId().");
      return null;
    }
    if (subId.format === 'opaque') {
      const row = store.userByRef(subId.id);
      log.debug("Leaving GnapSubject.usernameFromSubId().");
      return this.refIsForClient(row, ctx.client) ? this.nameOfUserRef(row)
                                                  : null;
    }
    // A SUBJECT THIS SERVICE ISSUED, IN EITHER FORM (2026-09-14):
    // `urn:uuid:<entryUUID>` is looked up in the directory and the legacy
    // `urn:sts:user:<name>` is read. `helpers.nameForSubject()` is the one
    // place that knows both, so this file cannot come to disagree with the
    // token endpoint about who a subject names.
    if (subId.format === 'iss_sub') {
      const named = subId.iss === ctx.issuer
        ? helpers.nameForSubject(subId.sub) : '';
      log.debug("Leaving GnapSubject.usernameFromSubId().");
      return named ? this.normaliseName(named) : null;
    }
    if (subId.format === 'uri') {
      const named = helpers.nameForSubject(subId.uri);
      if (named) {
        log.debug("Leaving GnapSubject.usernameFromSubId().");
        return this.normaliseName(named);
      }
    }
    if (subId.format === 'account') {
      const named = GnapSubject.nameInAddress(
        String(subId.uri).replace(/^acct:/, ''), ctx.issuer);
      log.debug("Leaving GnapSubject.usernameFromSubId().");
      return named ? this.normaliseName(named) : null;
    }
    if (subId.format === 'email') {
      log.debug("Leaving GnapSubject.usernameFromSubId().");
      // An email address is a hint for the sign-in screen's username field,
      // and nothing stronger.
      return this.normaliseName(GnapSubject.nameInAddress(subId.email,
                                                          ctx.issuer));
    }
    if (subId.format === 'aliases') {
      for (let i = 0; i < subId.identifiers.length; i++) {
        const inner = this.usernameFromSubId(subId.identifiers[i], ctx);
        if (inner) {
          log.debug("Leaving GnapSubject.usernameFromSubId().");
          return inner;
        }
      }
    }
    log.debug("Leaving GnapSubject.usernameFromSubId().");
    return null;
  }

  /**
   * Returns the username an address names (#3215): the whole address where a
   * person here is called that; the one person whose entry holds it as their
   * mail address; the part before the last `@` where what
   * follows is this service's own — the realm's domain, which it writes
   * after a name it invents an address for, or the issuer's host, which it
   * writes in an `acct:` URI; and otherwise the address, which names nobody.
   *
   * @param address - the address, without `acct:`
   * @param issuer - this service's issuer, when known
   * @returns the name, or '' for no address
   */
  static nameInAddress(address: unknown, issuer?: unknown): string {
    helpers.log.debug("Entering GnapSubject.nameInAddress().");
    const text = String(address == null ? '' : address).trim();
    const at = text.lastIndexOf('@');
    if (at <= 0 || helpers.subjectForName(text)) {
      helpers.log.debug("Leaving GnapSubject.nameInAddress(). Whole.");
      return text;
    }
    // Found in the require cache: the directory is a JavaScript route module
    // this file may not require (rule 1).
    try {
      const loaded = require.cache[require.resolve('../ldap/ldap_server')];
      const holders = loaded && loaded.exports &&
        typeof loaded.exports.peopleByMail === 'function'
        ? loaded.exports.peopleByMail(text) || [] : [];
      if (holders.length === 1 && holders[0].username) {
        helpers.log.debug("Leaving GnapSubject.nameInAddress(). By mail.");
        return String(holders[0].username);
      }
    } catch (e) {
      helpers.log.debug("Caught in GnapSubject.nameInAddress(): " +
                        ((e && (e as Error).message) || e));
      // A directory that cannot be asked names nobody by mail.
    }
    const domain = text.slice(at + 1).toLowerCase();
    const own = [String(realms.domainOf(realms.current()) || '')];
    try {
      own.push(new URL(String(issuer || '')).host);
    } catch (e) {
      helpers.log.debug("Caught in GnapSubject.nameInAddress(): " +
                        ((e && (e as Error).message) || e));
      // No issuer to compare: the realm's domain decides.
    }
    const ours = own.some(function (one: string): boolean {
      return !!one && one.toLowerCase() === domain;
    });
    helpers.log.debug("Leaving GnapSubject.nameInAddress(). " + ours);
    return ours ? text.slice(0, at) : text;
  }

  // WHETHER THE PRESENTING CLIENT IS AN ASSERTION'S AUDIENCE (#497). RFC
  // 9635 section 11.13: an assertion presented by a client that is not its
  // audience is how an end user is impersonated, and the case section 2.4
  // allows is an assertion the AS issued to the client presenting it — an
  // ID Token's `aud` holds the client's client_id (OIDC Core section 2),
  // and a SAML assertion this AS issued names the client in its
  // AudienceRestriction (`assertionsFor()`). `ctx.clientNames` is every name
  // the presenting client goes by (its identifier and client_ids); a context
  // that names none — a caller outside a grant request — asks nothing.
  private presenterIsAudience(audiences: string[], ctx: any): boolean {
    const { log } = this;
    log.debug("Entering GnapSubject.presenterIsAudience().");
    const names = Array.isArray(ctx && ctx.clientNames)
      ? ctx.clientNames.map(String).filter(function (one: string): boolean {
        return !!one;
      }) : [];
    if (!names.length) {
      log.debug("Leaving GnapSubject.presenterIsAudience(). Nobody to ask " +
                "about.");
      return true;
    }
    const answer = (audiences || []).some(function (one: string): boolean {
      return names.indexOf(String(one)) >= 0;
    });
    log.debug("Leaving GnapSubject.presenterIsAudience(). " + answer);
    return answer;
  }

  /**
   * VERIFIES AN INBOUND ASSERTION AND READS WHO IT NAMES — THE ONE READER
   * (2026-12-01). `usernameFromAssertion()` below and the cell routing hint
   * (`gnap_cells.ts`'s `hintOfAssertion()`) both read an assertion through
   * this method and nothing else, so neither can read a name the signature
   * did not cover. The hint used to read an ID Token's payload and a SAML
   * NameID without verifying either: the shape #2329 removed from the
   * subject reader, left behind in the routing. Every cell of a realm holds
   * the realm's signing keys (`sts_keys` is the global tier,
   * `persistence/tiers.js`), so any cell can run it.
   *
   * It does NOT ask whether the presenting client is the audience: that is
   * the caller's question (`presenterIsAudience()`), and the grant's own
   * resolution asks it wherever the grant is served. The audiences are
   * returned for it.
   *
   * The signature is verified once per REQUEST when the caller passes
   * `ctx.memo` (`signedReadOf()`); every other check runs on each call.
   *
   * @param assertion - `{ format, value }`, one of the `user` member's
   *   assertions (RFC 9635 section 2.4)
   * @param ctx - `{ oauthIssuer, memo }`: the issuer an ID Token is held to,
   *   when given, and the request's memo of verified signatures; anything
   *   else is ignored
   * @returns `{ ok: true, format, name, sub, audiences, mayAct }` — `name`
   *   an ID Token's `preferred_username` or a SAML NameID (null when
   *   absent), `sub` an ID Token's subject — or `{ ok: false }`
   */
  verifiedAssertion(assertion: any,
                    ctx?: any): { ok: boolean; format?: string;
                                  name?: string | null;
                                  sub?: string | null;
                                  sessionIndex?: string; id?: string;
                                  audiences?: string[]; mayAct?: any;
                                  cnf?: any;
                                  claims?: any } {
    const { log } = this;
    const { helpers } = this.deps;
    const context = ctx || {};
    const format = assertion && assertion.format;
    log.debug("Entering GnapSubject.verifiedAssertion(). format=" + format);
    if (format !== 'id_token' && format !== 'saml2') {
      log.debug("Leaving GnapSubject.verifiedAssertion(). Unsupported " +
                "format.");
      return { ok: false };
    }
    const signed = this.signedReadOf(assertion, context.memo);
    if (!signed.ok) {
      log.debug("Leaving GnapSubject.verifiedAssertion(). Does not " +
                "verify.");
      return { ok: false };
    }
    if (format === 'saml2') {
      log.debug("Leaving GnapSubject.verifiedAssertion(). A SAML " +
                "assertion.");
      return { ok: true, format: format, name: signed.name, sub: null,
               sessionIndex: signed.sessionIndex, id: signed.id,
               audiences: signed.audiences.slice(), mayAct: null };
    }
    const claims = signed.claims;
    const grace = require('../common/mode').expiredAssertionGraceS();
    // WHAT MAKES IT AN ID TOKEN. Every JWT this service signs is signed
    // with the same key; an access token carries `typ: 'Bearer'` and a
    // refresh token `typ: 'Refresh'`, and an ID Token carries NO `typ`
    // member since #118 (2026-09-22) — it said `typ: 'ID'`, which no
    // specification defines. What else is signed with it, a Logout Token
    // or a Command Token to the presenting client among them, names a
    // person and vouches for nobody. `ownTokenKind()` is the one answer,
    // the token exchange's too.
    if (!claims ||
        this.deps.loadOauth2().ownTokenKind(String(assertion.value || ''),
                                            claims) !== 'id_token' ||
        (context.oauthIssuer && claims.iss !== context.oauthIssuer) ||
        (claims.exp && claims.exp + grace < helpers.nowSec())) {
      log.debug("Leaving GnapSubject.verifiedAssertion(). Not a " +
                "current ID Token from this issuer.");
      return { ok: false };
    }
    // OIDC Core section 5.1 makes `preferred_username` a string. Anything
    // else is refused rather than read: `String()` of an object is a name
    // ("[object Object]") nobody chose.
    if (claims.preferred_username !== undefined &&
        claims.preferred_username !== null &&
        typeof claims.preferred_username !== 'string') {
      log.debug("Leaving GnapSubject.verifiedAssertion(). A " +
                "preferred_username that is not a string.");
      return { ok: false };
    }
    // RFC 8693 section 4.4's `may_act`, where this signed token carries
    // one — read only here, after the signature verified (#432). A SAML
    // assertion has no such claim (#186's WS-Trust decision).
    const mayAct = claims.may_act && typeof claims.may_act === 'object' &&
      !Array.isArray(claims.may_act) ? claims.may_act : null;
    const audiences = (Array.isArray(claims.aud) ? claims.aud
                                                 : [claims.aud]).map(String);
    log.debug("Leaving GnapSubject.verifiedAssertion(). An ID Token.");
    return { ok: true, format: format,
             name: claims.preferred_username || null,
             sub: String(claims.sub), audiences: audiences,
             mayAct: mayAct, cnf: claims.cnf || null,
             claims: claims };
  }

  // THE EXPENSIVE HALF: the signature, and what is read from the element it
  // covers. A SAML assertion is tried against every XML signing certificate
  // the realm holds, synchronously, before anybody is authenticated, so a
  // request is not made to pay for one twice: the cell routing hint and the
  // grant's resolution share it through `memo`, a Map the REQUEST owns
  // (`gnap_cells.ts` puts it on `req`, `createGrant()` passes it on). Never
  // a cache shared between requests: what verified depends on the realm and
  // the keys at that moment, and a request is one realm and one moment. The
  // key is the format and the exact value, so a different value is verified
  // afresh. What is kept is read and never written by the callers.
  private signedReadOf(assertion: any, memo: any): any {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapSubject.signedReadOf().");
    const format = String(assertion.format);
    const value = String(assertion.value || '');
    const key = format + ' ' + value;
    const kept = memo instanceof Map ? memo.get(key) : undefined;
    if (kept) {
      log.debug("Leaving GnapSubject.signedReadOf(). Verified already in " +
                "this request.");
      return kept;
    }
    let out: any = { ok: false };
    if (format === 'id_token') {
      try {
        // Signature only: section 2.4 lets an AS "accept a recently expired
        // assertion in order to help bootstrap a new session", and this AS
        // does, within `gnap.assertionMaxAgeS` of its expiry.
        // Whatever the realm signed it with: its default is a setting, and a
        // client registers its own.
        out = { ok: true,
                claims: helpers.verifyOwnCompactJws(value, { algorithms:
                  require('../common/crypto').JWS_ASYMMETRIC_ALGS }).claims };
        // AN ID TOKEN WHOSE CLIENT'S TOKENS ENDED (#3426), by its `azp` or
        // its audiences: it no longer says who signed in. Read as one that
        // did not verify.
        if (require('../oauth-oidc/dpop').endedTokenCode(out.claims,
                                                         'id_token')) {
          log.debug("GnapSubject.signedReadOf(): its client's tokens " +
                    "ended.");
          out = { ok: false };
        }
      } catch (e) {
        log.debug("Caught in GnapSubject.signedReadOf(): " +
                  ((e && e.message) || e));
        out = { ok: false };
      }
    } else {
      out = this.signedSamlReadOf(value);
    }
    if (memo instanceof Map) {
      memo.set(key, out);
    }
    log.debug("Leaving GnapSubject.signedReadOf(). ok=" + out.ok);
    return out;
  }

  // A SAML assertion's signature, then its NameID and Audiences from the
  // element that verified.
  private signedSamlReadOf(value: string): any {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapSubject.signedSamlReadOf().");
    const xml = Buffer.from(value, 'base64url').toString('utf8');
    // Any generation of this realm's XML key (#42).
    const result = helpers.verifyOwnXml(xml, { element: 'Assertion' });
    if (!result.ok) {
      log.debug("Leaving GnapSubject.signedSamlReadOf(). Does not " +
                "verify.");
      return { ok: false };
    }
    // **READ FROM THE ELEMENT THAT VERIFIED, NEVER FROM THE TEXT (2026-11-30,
    // ASVS 5.0.0 1.5.3).** These two values were regular expressions over
    // the raw document, which matched an <Audience> or a <NameID> placed
    // outside the signed <Assertion> (the shared verifier accepted the
    // first signed one anywhere), or cut a NameID short at a comment that
    // exclusive canonicalization drops from what was signed. The verifier
    // now requires the ROOT to be the signed <Assertion>, and both are read
    // from that root's own <Conditions> and <Subject> through the DOM,
    // whose text is the text that was signed.
    let root: any = null;
    try {
      root = new xmldom.DOMParser().parseFromString(xml, 'text/xml')
        .documentElement;
    } catch (e) {
      log.debug("Caught in GnapSubject.signedSamlReadOf(): " +
                ((e && e.message) || e));
      root = null;
    }
    const childOf = function (parent: any, local: string): any {
      log.debug("Entering childOf(). local=" + local);
      const kids = parent ? parent.childNodes : null;
      for (let i = 0; kids && i < kids.length; i++) {
        if (kids[i].nodeType === 1 && kids[i].localName === local) {
          log.debug("Leaving childOf(). Found.");
          return kids[i];
        }
      }
      log.debug("Leaving childOf(). None.");
      return null;
    };
    // Its subject was never verified, so it vouches for nobody.
    if (require('../saml/assertion_subject').unverified(root)) {
      log.debug("Leaving GnapSubject.signedSamlReadOf(). Its subject was " +
                "not verified.");
      return { ok: false };
    }
    const audiences: string[] = [];
    const conditions = childOf(root, 'Conditions');
    const restrictions = conditions ? conditions.childNodes : null;
    for (let i = 0; restrictions && i < restrictions.length; i++) {
      if (restrictions[i].nodeType !== 1 ||
          restrictions[i].localName !== 'AudienceRestriction') {
        continue;
      }
      const each = restrictions[i].childNodes;
      for (let j = 0; j < each.length; j++) {
        if (each[j].nodeType === 1 && each[j].localName === 'Audience') {
          audiences.push(String(each[j].textContent || '').trim());
        }
      }
    }
    const nameId = childOf(childOf(root, 'Subject'), 'NameID');
    const named = nameId ? String(nameId.textContent || '').trim() : '';
    log.debug("Leaving GnapSubject.signedSamlReadOf().");
    const statement = childOf(root, 'AuthnStatement');
    return { ok: true, name: named || null, audiences: audiences,
             id: String(root.getAttribute('ID') || ''),
             sessionIndex: String((statement &&
               statement.getAttribute('SessionIndex')) || '') };
  }

  // AN ID TOKEN BOUND TO A KEY (OpenID Connect Key Binding, `cnf.jwk`) is
  // presented by proving that key, and what proves a key here is the grant
  // request's own signature: the client instance's key has to be the token's.
  // One named by a certificate thumbprint is never it.
  private unprovedKey(claims: any, ctx: any): boolean {
    const { log } = this;
    log.debug("Entering GnapSubject.unprovedKey().");
    const identity = String((ctx && ctx.keyIdentity) || '');
    const unproved = !!this.deps.loadOauth2().boundIdTokenRefusal(claims,
      identity.indexOf('jkt:') === 0 ? identity.slice('jkt:'.length) : '');
    log.debug("Leaving GnapSubject.unprovedKey(). " + unproved);
    return unproved;
  }

  // Whose an assertion of this realm's is by its own ID, which says so where
  // it was issued on no session. One issued on a session that is over is a
  // hint: whoever signed out is asked again.
  private whomItsIdNames(id: string, index: string, named: string | null):
      { name: string | null, hint: boolean, unread?: boolean } {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapSubject.whomItsIdNames().");
    let sub = '';
    try {
      sub = String(helpers.subjectForNameOrThrow(named || '') || '');
    } catch (e) {
      log.debug("Caught in GnapSubject.whomItsIdNames(): " +
                ((e && e.message) || e));
      log.debug("Leaving GnapSubject.whomItsIdNames(). Unread.");
      return { name: null, hint: false, unread: true };
    }
    const about = require('../saml/assertion_subject').isAbout(id, sub);
    log.debug("Leaving GnapSubject.whomItsIdNames(). " + about);
    return { name: about === false ? null : named || null,
             hint: about !== true || (!!index && index !== id) };
  }

  // Who an inbound assertion names, for the grant it is presented with: the
  // one reader above, then section 11.13's question of whether the
  // presenting client is its audience.
  private usernameFromAssertion(assertion: any,
                                ctx: any): { ok: boolean; username?: string;
                                             hint?: boolean;
                                             unread?: boolean;
                                             mayAct?: any;
                                             audience?: boolean;
                                             unproved?: boolean;
                                             claims?: any } {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapSubject.usernameFromAssertion(). format=" +
              (assertion && assertion.format));
    const read = this.verifiedAssertion(assertion, ctx);
    if (!read.ok) {
      log.debug("Leaving GnapSubject.usernameFromAssertion(). Does not " +
                "verify.");
      return { ok: false };
    }
    if (!this.presenterIsAudience(read.audiences, ctx)) {
      log.debug("Leaving GnapSubject.usernameFromAssertion(). The " +
                "assertion's audience is another client.");
      return { ok: false, audience: true };
    }
    if (this.unprovedKey(read, ctx)) {
      log.debug("Leaving GnapSubject.usernameFromAssertion(). Bound to " +
                "another key.");
      return { ok: false, unproved: true };
    }
    // WHOM IT NAMES IS A SUBJECT, NOT A NAME: they may have been renamed, and
    // the name given to somebody else. An ID Token says it; a SAML assertion
    // of this realm's names the session it was issued in, whose person it is.
    // Where neither can say, the name is a hint, and vouches for nobody.
    let name = read.name;
    let hint = false;
    const session = read.format === 'id_token' || !read.sessionIndex ? null
      : this.deps.loadAuthn().sessionById(read.sessionIndex);
    const sub = String((read.format === 'id_token' ? read.sub
      : session && session.user && session.user.sub) || '');
    if (/^urn:uuid:/i.test(sub) && helpers.hasSubjectResolver()) {
      try {
        name = helpers.nameForSubjectOrThrow(sub) || null;
      } catch (e) {
        log.debug("Caught in GnapSubject.usernameFromAssertion(): " +
                  ((e && e.message) || e));
        log.debug("Leaving GnapSubject.usernameFromAssertion(). Unread.");
        return { ok: false, unread: true };
      }
    } else if (read.format === 'id_token') {
      // A client's own subject for them: the register says whose it is.
      const behind = this.deps.loadOauth2().personOfIdToken(read.claims);
      if (behind.unread) {
        log.debug("Leaving GnapSubject.usernameFromAssertion(). Unread.");
        return { ok: false, unread: true };
      }
      name = behind.username || (behind.gone ? null
        : read.name || helpers.nameForSubject(read.sub));
      hint = !behind.username;
    } else if (session && session.user && session.user.username) {
      name = session.user.username;
    } else {
      // Or its own ID, where it was issued on none.
      const whom = this.whomItsIdNames(String(read.id || ''),
        String(read.sessionIndex || ''), read.name || null);
      if (whom.unread) {
        log.debug("Leaving GnapSubject.usernameFromAssertion(). Unread.");
        return { ok: false, unread: true };
      }
      name = whom.name;
      hint = whom.hint;
    }
    log.debug("Leaving GnapSubject.usernameFromAssertion(). " + read.format +
              " for " + name);
    return name ? { ok: true, username: this.normaliseName(name), hint: hint,
                    mayAct: read.mayAct || null,
                    claims: read.format === 'id_token' ? read.claims
                                                       : undefined } :
           { ok: false };
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before. The loaders keep every require
  // as lazy as it was.
  /**
   * Returns the real modules and lazy loaders the instance was built from
   * before the composition root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GnapSubjectDeps {
    helpers.log.debug("Entering GnapSubject.defaultDeps().");
    helpers.log.debug("Leaving GnapSubject.defaultDeps().");
    return {
      helpers: helpers,
      STS: helpers.STS,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes,
      config: config,
      store: store,
      loadPersonAttributes: function () {
        return require('../saml/person_attributes');
      },
      loadClaimAttributes: function () {
        return require('../common/claim_attributes');
      },
      loadOauth2: function () {
        return require('../oauth-oidc/oauth2');
      },
      loadSaml2: function () {
        return require('../saml/saml2');
      },
      loadAuthn: function () {
        return require('../authn/authn');
      },
      loadPairwise: function () {
        return require('../oauth-oidc/pairwise_subjects');
      }
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<GnapSubject>(
  'gnap/gnap_subject',
  () => new GnapSubject(GnapSubject.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Who the GNAP resource owner is, in both directions: Subject Identifiers and
 * assertions out, a client's `user` in.
 *
 * @namespace
 */
export = {
  GnapSubject: GnapSubject,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: GnapSubject): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  SUB_ID_FORMATS_SUPPORTED: GnapSubject.SUB_ID_FORMATS_SUPPORTED,
  ASSERTION_FORMATS_SUPPORTED: GnapSubject.ASSERTION_FORMATS_SUPPORTED,
  opaqueIdFor: slot.forward('opaqueIdFor'),
  subIdsFor: slot.forward('subIdsFor'),
  assertionsFor: slot.forward('assertionsFor'),
  resolveUser: slot.forward('resolveUser'),
  verifiedAssertion: slot.forward('verifiedAssertion'),
  normaliseName: slot.forward('normaliseName')
};
