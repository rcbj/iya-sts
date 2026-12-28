// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: krb5_home.ts
//
// ---------------------------------------------------------------------------
// A KERBEROS REQUEST OVER MS-KKDCP IS ANSWERED IN ITS CLIENT'S HOME CELL (#98
// D2, D10, 2026-09-28).
//
// A person is homed in one cell (`common/cells.ts`), and everything a KDC
// consults about them is there: their long-term keys (sealed on their entry,
// `krb5_person_keys.ts`), whether the account is disabled, their second
// factor, the PAC's facts, and the sign-out instant a TGS-REQ is refused on
// (`signedOutAt`, a field of the CELL-tier `krb5.principals` row —
// `persistence/tiers.js`). So a request whose client is homed elsewhere is
// sent there WHOLE, over the inter-cell channel, and that cell's KDC answers
// it; the reply is piped back untouched. This is §5's "Kerberos AS-REQ …
// forwarded the same way" — the request travels, the person's data does not.
//
// **PLACEMENT IS NOT THE KDC'S CONCERN**, so rather than teach `krb5_kdc.js`
// about cells this is a route of its own, registered on
// `POST /KdcProxy` JUST BEFORE the KDC's (`common/protocol_stack.ts`), that
// decodes just enough to find the client and either relays the request or
// calls `next()` — after which the KDC's own handler runs exactly as it
// always did. (It was first placed here because the parent project's tests
// image copied `krb5_kdc.js` and its requires, an obligation until #1280;
// that is history now.) It REQUIRES the codec
// (`krb5_messages`, `krb5_asn1`, `krb5_bytes`), `common/crypto.js` for the
// one decryption it makes (#2647 P2), and the principal database; it edits
// none of them, and none of them requires it.
//
// **WHO THE CLIENT IS, PER MESSAGE:**
//
//   * **AS-REQ** — the `cname` in the request body, in the Kerberos realm the
//     body names. A FAST-armored AS-REQ is routed by its OUTER body: the inner
//     one cannot be read before the armor key is, and every client this KDC
//     is tested against copies the body into the armor (RFC 6113 section
//     5.4.2 lets the outer body be anything; a client that sends a different
//     cname outside is answered by the cell the outer name is homed in).
//   * **TGS-REQ** — the client of the TICKET, which is inside its encrypted
//     part. The krbtgt key is on an APPLICATION entry (`krbtgt/<REALM>`,
//     #169), which is the global tier, so every cell can open a TGT and read
//     its `cname` — and does, here, only to route. It is served AT HOME and
//     not wherever it arrives, although every cell could decrypt it, because
//     what a TGS exchange decides on is the home cell's: the sign-out instant
//     (a TGT stamped signed out at home would be honoured by a cell that
//     never heard of the stamp), the disabled account, and the person the PAC
//     describes. An S4U2Self request (PA-FOR-USER, PA-S4U-X509-USER) is
//     routed by the USER it names rather than by the service asking, for the
//     same reason. A client or user of ANOTHER realm that is served here is
//     routed by that realm's name for them (#3440).
//   * Anything else — a ticket of a realm that is not served here, a
//     service's own ticket, a name with more than one component, a message
//     that does not decode — is answered where it arrived, by the KDC, in its
//     own words.
//
// **A TICKET THAT IS SHOWN IN ANOTHER REQUEST IS ASKED ABOUT (#3440)**: an
// S4U2Proxy's evidence, a user-to-user ticket and the acceptor's AP-REQ name
// a person the request is not routed by, and a TGS-REQ this module could not
// place names one it was not. `askHome()` asks that person's home cell the
// KDC's own questions, one call of the operation `kerberos-client-standing`:
// yes, no with an error code, or it cannot say, and nothing else about them.
// Nothing is asked for a person who is resident here, for a principal this
// cell holds that is no person's, or for a realm another service answers for.
// A home that cannot be asked, that does not know the question (an earlier
// version, while cells are upgraded) or that nobody knows is
// KDC_ERR_SVC_UNAVAILABLE: what cannot be seen is not taken for a yes.
//
// **AND THE RAW SOCKETS ON TCP AND UDP 88 (#588, 2026-10-12).** Until this
// date they were not placed: `krb5_kdc.js` handed each message straight to
// its own answer, so a traveller whose `krb5.conf` names port 88 and whose
// packets reached a visiting cell was answered THERE — an unknown principal in
// product, a freshly made one in development. The KDC now asks a MESSAGE
// ROUTER before it answers (`setMessageRouter()`), and `install()` below
// fills it with `routeMessage()`, which makes the SAME decision this route
// makes — `clientOf()`, then the routing index — so the two doors cannot
// disagree about where a person is answered. A request for somebody homed
// elsewhere is the inter-cell operation `kdc-message`: its bytes, the
// transport and the client's address as this cell saw it, answered at home by
// `answerRelayed()` through the KDC's `answerMessage()` — the code its own
// sockets run — and the reply's bytes and refusal sent back. This cell's
// socket then writes it exactly as one it made: the TCP length prefix, and on
// UDP RFC 4120 section 7.2.1's size limit, so an oversized relayed reply is
// KRB_ERR_RESPONSE_TOO_BIG and the client retries over TCP (rcbj's decision
// on #588). The KDC is handed in (`install(kdc)`, from
// `common/protocol_stack.ts` just after it is required) rather than required
// here, because requiring the JavaScript KDC from this module would register
// its `/KdcProxy` before this one's; and the KDC requires nothing new.
//
// **A HOME THAT CANNOT BE REACHED IS FAIL-CLOSED**, as a relayed MS-KKDCP
// request is answered 503 (`cell_channel.ts`'s `relay()`, #98 D6): the client
// is told KDC_ERR_SVC_UNAVAILABLE (29, STS-KRB-0207), which MIT and Heimdal
// read as "try the next KDC". Answering it here instead would be the
// exception this closed. A realm's hard geofence (`cells.hardGeofence`)
// refuses with KDC_ERR_POLICY (12), the serve policy's own code.
//
// **SINGLE-CELL MODE DOES NOT DECODE ANYTHING**: the handler calls `next()`
// before it reads the body, and `install()` sets no router on the KDC
// (`cells.id` is restart-only), so port 88 is answered byte for byte as it
// was.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import cells = require('../common/cells');
import cellPlacement = require('../common/cell_placement');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import logInterval = require('../common/log_interval');
import asn1Module = require('./krb5_asn1');
import msgsModule = require('./krb5_messages');
import kbytesModule = require('./krb5_bytes');
import stsCrypto = require('../common/crypto');

// `any` for the checker: the codec is untyped JavaScript (this repository's
// own since #1280, and not annotated yet).
const asn1: any = asn1Module;
const msgs: any = msgsModule;
const kbytes: any = kbytesModule;

const log = bunyan.createLogger({ name: 'sts-krb5-home' });

// The inter-cell operation a port-88 message travels home as.
const KDC_MESSAGE_OP = 'kdc-message';
// And the one a ticket's client is asked about with.
const STANDING_OP = 'kerberos-client-standing';
// KDC_ERR_SVC_UNAVAILABLE and KDC_ERR_POLICY (RFC 4120 section 7.5.9).
import KerberosProperties = require('./properties');
const SVC_UNAVAILABLE = KerberosProperties.SVC_UNAVAILABLE;
const POLICY = KerberosProperties.POLICY;

// What the serve policy's refusal says, as relayToHome()'s does.
const FENCED = 'this account cannot be served from here';

// What a home cell may answer, by the code it answers with.
const REASONS: Record<number, string> = {
  6: 'the ticket\'s client is not a person\'s own username',
  8: 'the name is not unique, so it has no ticket in this realm',
  12: 'the client\'s realm gives no tickets now',
  18: 'the account is disabled',
  20: 'the client signed out',
  29: 'the client\'s home cell cannot answer; try again'
};

/**
 * Who a Kerberos request is about, as the routing index keys them.
 */
interface Client {
  realmId: string;
  name: string;
}

/**
 * The placement of a KDC request: the MS-KKDCP route registered ahead of the
 * KDC's own, the router the KDC's port-88 sockets ask, the operation a home
 * cell answers a relayed message with, and the decoding that finds the
 * client.
 */
class Krb5Home {
  // The KDC, handed in by install(); null until then.
  private kdc: any = null;

  /**
   * Builds it. It holds nothing until install().
   */
  constructor() {
    log.debug("Entering Krb5Home.constructor().");
    log.debug("Leaving Krb5Home.constructor().");
  }

  /**
   * The Kerberos message a KDC-PROXY-MESSAGE carries, unframed — the same
   * reading the KDC's own `/KdcProxy` makes.
   *
   * @param body - the request body (a Buffer; `application/kerberos` is
   *   parsed raw)
   * @returns the message, or null when the body is not one
   */
  static messageOf(body: unknown): Uint8Array | null {
    log.debug("Entering Krb5Home.messageOf().");
    if (!body || !(body as any).length || typeof body === 'string') {
      log.debug("Leaving Krb5Home.messageOf(). No body.");
      return null;
    }
    try {
      // KDC-PROXY-MESSAGE ::= SEQUENCE { kerb-message [0] OCTET STRING, ... }
      const outer = asn1.readTlv(kbytes.toBytes(body), 0);
      const fields = asn1.readTaggedSequence(outer.value);
      const framed = asn1.decOctetString(fields[0]);
      if (!framed || framed.length < 4) {
        log.debug("Leaving Krb5Home.messageOf(). Too short.");
        return null;
      }
      const declared = (framed[0] << 24 | framed[1] << 16 | framed[2] << 8 |
                        framed[3]) >>> 0;
      log.debug("Leaving Krb5Home.messageOf().");
      return framed.subarray(4, 4 + declared);
    } catch (e) {
      log.debug("Caught in Krb5Home.messageOf(): " + ((e && e.message) || e));
      return null;
    }
  }

  // A one-component name in the realm's own Kerberos realm, which is what a
  // directory person's principal is; '' for anything else.
  private static personName(principals: any, principal: any,
                            realm: string): string {
    log.debug("Entering Krb5Home.personName().");
    // AN NT-ENTERPRISE NAME (#2705) routes by the person it names, the
    // KDC's own resolution, so a UPN is answered in its holder's home.
    const named = typeof principals.resolveEnterpriseName === 'function'
      ? principals.resolveEnterpriseName(principal, realm) : null;
    if (named) {
      log.debug("Leaving Krb5Home.personName(). An enterprise name.");
      return named.outcome === 'person' ? String(named.name.name[0]) : '';
    }
    const parts = (principal && principal.name) || [];
    const ours = String(principals.REALM || '');
    log.debug("Leaving Krb5Home.personName().");
    return parts.length === 1 && parts[0] && String(realm) === ours
      ? String(parts[0]) : '';
  }

  // The same for a client who may be of ANOTHER realm that is served here
  // (#3440): the person, and the trust realm that holds them. Null for
  // nobody to route by.
  private static clientIn(principals: any, principal: any,
                          realm: string): Client | null {
    log.debug("Entering Krb5Home.clientIn().");
    const home = principals.clientsRealm(realm) || realms.current();
    const name = realms.run(home, function (): string {
      return Krb5Home.personName(principals, principal, realm);
    });
    log.debug("Leaving Krb5Home.clientIn().");
    return name ? { realmId: String(home.id), name: name } : null;
  }

  // The client of a ticket-granting ticket, read by opening it under this
  // realm's krbtgt key (the current version, or a previous one still kept —
  // the KDC's own `ticketKeyFor()` rule). Null when it will not open here.
  // What it reads only chooses the cell a request is sent to; whether a
  // trust-realm ticket is accepted (`partnerHolds()`) is asked by the KDC
  // that answers it, in that cell.
  private static async ticketClient(principals: any,
                                    apReq: any): Promise<Client | null> {
    log.debug("Entering Krb5Home.ticketClient().");
    const ticket = apReq.ticket;
    const service = principals.find(ticket.sname.name, ticket.realm);
    if (!service) {
      log.debug("Leaving Krb5Home.ticketClient(). No such service here.");
      return null;
    }
    const enc = ticket.encPart;
    let key: any = null;
    if (!service.directoryKeys || enc.kvno === null ||
        enc.kvno === undefined || enc.kvno === service.kvno) {
      key = await principals.longTermKey(service, enc.etype);
    } else {
      const kept = principals.retainedKeyFor(service, enc.etype, enc.kvno);
      key = kept ? kept.key : null;
    }
    if (!key) {
      log.debug("Leaving Krb5Home.ticketClient(). No key.");
      return null;
    }
    const part = msgs.readEncTicketPart(await stsCrypto.krb5Decrypt(
      enc.etype, key, stsCrypto.KRB5_KEY_USAGE.KDC_REP_TICKET, enc.cipher));
    log.debug("Leaving Krb5Home.ticketClient().");
    return Krb5Home.clientIn(principals, part.cname, part.crealm);
  }

  /**
   * Finds the person a KDC request is about, in the trust realm the KDC
   * would answer it in.
   *
   * @param message - the Kerberos message
   * @param pinned - the trust realm a realm-prefixed `/KdcProxy` names, or
   *   null for the bare path, which routes by the Kerberos realm's name
   * @returns a promise of `{ realmId, name }`, or null when the request
   *   names no person this could route by
   */
  static async clientOf(message: Uint8Array,
                        pinned: any): Promise<Client | null> {
    log.debug("Entering Krb5Home.clientOf().");
    const identified = msgs.identify(message);
    const AS = msgs.APPLICATION.AS_REQ;
    const TGS = msgs.APPLICATION.TGS_REQ;
    if (!identified || (identified.applicationNumber !== AS &&
                        identified.applicationNumber !== TGS)) {
      log.debug("Leaving Krb5Home.clientOf(). Not a KDC request.");
      return null;
    }
    // The principal database, lazily: it is the KDC's, loaded with it, and
    // this route is registered just before the KDC is required.
    const principals: any = require('./krb5_principals');
    const request = msgs.readKdcReq(message);
    const body = request.reqBody || {};
    const padata: any[] = request.padata || [];
    const paOf = function (type: number) {
      log.debug("Entering paOf().");
      log.debug("Leaving paOf().");
      return padata.filter(function (pa) {
        return pa.type === type;
      })[0];
    };
    const paTgs = identified.applicationNumber === TGS
      ? paOf(msgs.PA_TYPE.TGS_REQ) : null;
    const apReq = paTgs ? msgs.readApReq(paTgs.value) : null;
    // The KDC's own routing (`krb5_kdc.js`'s routeOf()): a realm-prefixed
    // path is pinned; otherwise the realm is the one answering to the name —
    // the ticket's for a TGS-REQ, whose outer body may say anything under
    // FAST.
    const asked = String((apReq && apReq.ticket.realm) || body.realm || '');
    const realm = pinned || principals.trustRealmFor(asked) ||
                  realms.DEFAULT_REALM;
    const client: Client | null = await realms.run(realm, async function () {
      if (identified.applicationNumber === AS) {
        const name = Krb5Home.personName(principals, body.cname, body.realm);
        return name ? { realmId: String(realm.id), name: name } : null;
      }
      const forUser = paOf(msgs.PA_TYPE.FOR_USER);
      if (forUser) {
        const read = msgs.readPaForUser(forUser.value);
        return Krb5Home.clientIn(principals, read.userName, read.userRealm);
      }
      const x509 = paOf(msgs.PA_TYPE.S4U_X509_USER);
      if (x509) {
        const read: any = require('./krb5_delegation')
          .readS4uX509User(x509.value);
        return Krb5Home.clientIn(principals, read.cname, read.crealm);
      }
      return apReq ? Krb5Home.ticketClient(principals, apReq) : null;
    });
    log.debug("Leaving Krb5Home.clientOf(). " + (client ? 'A person.' :
                                                  'Nobody to route by.'));
    return client;
  }

  /**
   * The route: relays a request whose client is homed in another cell, and
   * hands every other one to the KDC's own handler.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the KDC's `/KdcProxy`
   */
  handle(req: any, res: any, next: () => void): void {
    log.debug("Entering Krb5Home.handle().");
    if (!cells.isMulti() || req.stsCellRelay) {
      log.debug("Leaving Krb5Home.handle(). Here.");
      next();
      return;
    }
    const message = Krb5Home.messageOf(req.body);
    if (!message) {
      log.debug("Leaving Krb5Home.handle(). The KDC refuses it.");
      next();
      return;
    }
    Krb5Home.clientOf(message, req.realm || null)
      .then(function (client) {
        return client
          ? cellPlacement.relayToHome(req, res, client.realmId, 'name',
                                      client.name, 'kdc-proxy')
          : false;
      })
      .then(function (relayed: boolean) {
        if (!relayed) {
          next();
        }
      }, function (e: any) {
        // A request this could not read, or a lookup that failed, is the
        // KDC's to answer — in its own words, where it arrived.
        log.debug("Caught in Krb5Home.handle(): " + ((e && e.message) || e));
        if (!res.headersSent) {
          next();
        }
      });
    log.debug("Leaving Krb5Home.handle(). Placing it.");
  }

  /**
   * Installs the port-88 half: the `kdc-message` operation another cell
   * calls, and — in a service deployed as cells only — the KDC's message
   * router. Called by `common/protocol_stack.ts` just after `krb5_kdc.js` is
   * required, with that module, so this one never requires it.
   *
   * @param kdc - the KDC module (`kerberos/krb5_kdc.js`)
   * @returns whether a router was set
   */
  install(kdc: any): boolean {
    log.debug("Entering Krb5Home.install().");
    const self = this;
    if (!kdc || typeof kdc.setMessageRouter !== 'function' ||
        typeof kdc.answerMessage !== 'function') {
      log.debug("Leaving Krb5Home.install(). No seam on that KDC.");
      return false;
    }
    this.kdc = kdc;
    // The operation is registered in every mode, as every other module's
    // is: it is reachable only over the inter-cell listener, which a single
    // cell never binds.
    require('../common/cell_channel').registerOp(KDC_MESSAGE_OP,
      function (body: any, ctx: any) {
        return self.answerRelayed(body, ctx);
      });
    require('../common/cell_channel').registerOp(STANDING_OP,
      function (body: any, ctx: any) {
        return self.answerStanding(body, ctx);
      }, { reads: 'unless-current' });
    if (!cells.isMulti()) {
      log.debug("Leaving Krb5Home.install(). Single-cell: no router.");
      return false;
    }
    require('./krb5_principals').setHomeAsker(function (question: any) {
      return self.askHome(question);
    });
    kdc.setMessageRouter(function (bytes: Uint8Array, ctx: any) {
      return self.routeMessage(bytes, ctx);
    });
    log.debug("Leaving Krb5Home.install(). The router is set.");
    return true;
  }

  // A KRB-ERROR made by the KDC in the client's trust realm, so its realm
  // and the default sname are that realm's Kerberos name.
  private refuse(realmId: string, code: number, errorCode: string,
                 eText: string): any {
    log.debug("Entering Krb5Home.refuse().");
    const kdc = this.kdc;
    const realm = realms.get(realmId) || realms.DEFAULT_REALM;
    log.debug("Leaving Krb5Home.refuse().");
    return realms.run(realm, function () {
      // error-code: none — the code is the caller's, passed in as errorCode
      return kdc.errorReply(code, { errorCode: errorCode, eText: eText });
    });
  }

  // The error code the serve policy refuses a person's traffic with, or ''.
  private static fenceRefusal(realmId: string, home: string): string {
    log.debug("Entering Krb5Home.fenceRefusal().");
    let decision: any = { allowed: false };
    try {
      decision = require('../common/cell_transfer').serveDecision({
        realm: realmId, subject: '', homeCell: home,
        servingCell: cells.id() });
    } catch (e) {
      log.debug("Caught in Krb5Home.fenceRefusal(): " +
                ((e && e.message) || e));
      decision = { allowed: false };
    }
    log.debug("Leaving Krb5Home.fenceRefusal().");
    return decision && decision.allowed ? ''
      : errorCodes.codeOf(decision) || 'STS-CELL-0183';
  }

  // Whether this cell itself holds what a ticket's client is judged by, where
  // the routing index names no home for them: a principal that is no
  // person's, or one of a person made here.
  private static heldHere(principals: any, realm: any, name: string,
                          crealm: string): boolean {
    log.debug("Entering Krb5Home.heldHere().");
    if (require('../common/cell_sessions').isProjected(String(realm.id),
                                                       'name', name)) {
      log.debug("Leaving Krb5Home.heldHere(). A projection.");
      return false;
    }
    const held = realms.run(realm, function (): boolean {
      return !!principals.find([name], crealm);
    });
    log.debug("Leaving Krb5Home.heldHere(). " + held);
    return held;
  }

  // Says, once a minute, that a client's home cell did not answer about them.
  // Returns the code the refusal is recorded under.
  private static homeSilent(home: string, e: any): string {
    log.debug("Entering Krb5Home.homeSilent().");
    log.debug("Caught in Krb5Home.askHome(): " + ((e && e.message) || e));
    const more = logInterval.due('STS-KRB-0207');
    if (more !== null) {
      log.error(errorCodes.tag('STS-KRB-0207') + 'krb5: the home cell ' +
                (home ? '"' + home + '" ' : '') + 'of a ticket\'s client ' +
                'could not be asked about them: ' +
                String((e && e.message) || e).replace(/\.$/, '') +
                '. The ticket is refused; a new try may pass.' + more);
    }
    log.debug("Leaving Krb5Home.homeSilent().");
    return 'STS-KRB-0207';
  }

  /**
   * Asks a person's home cell whether a ticket of theirs, or one for them,
   * is good: what `krb5_principals.js` asks through `setHomeAsker()`.
   *
   * @param question - `{ crealm, name, authtime, issued, rid, account,
   *   named }`, as `refusalAtHome()` makes it
   * @returns a promise of null where this cell answers, else `{ refusal }`:
   *   null for a yes, or `{ code, errorCode, eText }`
   */
  async askHome(question: any): Promise<any> {
    log.debug("Entering Krb5Home.askHome().");
    const principals: any = require('./krb5_principals');
    // Null for a realm of another service, which has no home cell here, and
    // for one that is not served now, which the caller refuses.
    const realm = question.crealm === String(principals.REALM || '')
      ? realms.current() : principals.clientsRealm(question.crealm);
    if (!cells.isMulti() || !realm) {
      log.debug("Leaving Krb5Home.askHome(). Not another cell's.");
      return null;
    }
    const refused = function (code: number, errorCode: string,
                              eText: string): any {
      log.debug("Entering refused().");
      log.debug("Leaving refused().");
      return { refusal: { code: code, errorCode: errorCode, eText: eText } };
    };
    // An index that cannot be read is not "nobody knows them": what this cell
    // holds under the name may be of a person who has their home elsewhere.
    let home = '';
    try {
      home = await require('../common/cell_routing')
        .homeOf(String(realm.id), 'name', question.name, true);
    } catch (e) {
      log.debug("Leaving Krb5Home.askHome(). No index.");
      return refused(SVC_UNAVAILABLE, Krb5Home.homeSilent('', e),
                     REASONS[SVC_UNAVAILABLE]);
    }
    if (home === cells.id() ||
        (!home && Krb5Home.heldHere(principals, realm, question.name,
                                    question.crealm))) {
      log.debug("Leaving Krb5Home.askHome(). Held here.");
      return null;
    }
    const fenced = home && cells.get(home)
      ? Krb5Home.fenceRefusal(String(realm.id), home) : '';
    if (fenced) {
      log.debug("Leaving Krb5Home.askHome(). The serve policy.");
      return refused(POLICY, fenced, FENCED);
    }
    try {
      if (!home || !cells.get(home)) {
        throw new Error('no cell is known to hold the person');
      }
      const said = await require('../common/cell_channel').call(home,
        STANDING_OP, Object.assign({ realm: realms.currentId() }, question));
      if (said && said.standing === 'yes') {
        log.debug("Leaving Krb5Home.askHome(). A yes.");
        return { refusal: null };
      }
      const code = Number(said && said.code);
      if (!said || said.standing !== 'no' || !REASONS[code]) {
        throw new Error('cell "' + home + '" gave no answer');
      }
      log.debug("Leaving Krb5Home.askHome(). A no.");
      return refused(code, /^STS-[A-Z0-9]+-\d{4}$/.test(said.errorCode)
        ? said.errorCode : 'STS-KRB-0207', REASONS[code]);
    } catch (e) {
      log.debug("Leaving Krb5Home.askHome(). It cannot say.");
      return refused(SVC_UNAVAILABLE, Krb5Home.homeSilent(home, e),
                     REASONS[SVC_UNAVAILABLE]);
    }
  }

  /**
   * The `kerberos-client-standing` operation, at home: askHome()'s question,
   * answered in the realm that asks and never passed on (one hop).
   *
   * @param body - the question, with `realm`, the trust realm that asks
   * @param ctx - `{ peer }`, the calling cell
   * @returns a promise of `{ standing: 'yes' }` or `{ standing: 'no', code,
   *   errorCode }`; it throws where this cell cannot say
   */
  async answerStanding(body: any, ctx: any): Promise<any> {
    log.debug("Entering Krb5Home.answerStanding(). From " +
              String((ctx && ctx.peer) || '?'));
    const principals: any = require('./krb5_principals');
    const b = body || {};
    const asking = realms.get(String(b.realm || ''));
    const name = String(b.name || '');
    const crealm = String(b.crealm || '');
    if (!asking || !name || !crealm) {
      log.debug("Leaving Krb5Home.answerStanding(). No question.");
      throw new Error('no realm and client to answer for');
    }
    const refusal = await realms.run(asking, async function () {
      const realm = crealm === String(principals.REALM || '')
        ? asking : principals.clientsRealm(crealm);
      // Re-homed since, or never here: a cell that does not hold the person
      // has nothing to say about them.
      if (!realm || await require('../common/cell_routing')
        .homeOf(String(realm.id), 'name', name) !== cells.id()) {
        throw new Error('this cell is not the person\'s home');
      }
      return principals.answerAtHome({ crealm: crealm, name: name,
        authtime: b.authtime, issued: b.issued,
        rid: typeof b.rid === 'number' ? b.rid : null,
        account: b.account === true, named: b.named === true });
    });
    log.debug("Leaving Krb5Home.answerStanding().");
    return refusal ? { standing: 'no', code: refusal.code,
                       errorCode: refusal.errorCode } : { standing: 'yes' };
  }

  /**
   * The KDC's message router: a port-88 message whose client is homed in
   * another cell is answered there, and every other one is left to this
   * cell's KDC (null). The same decision `handle()` makes for MS-KKDCP.
   *
   * @param bytes - the complete Kerberos message, unframed
   * @param ctx - `{ transport, peer: { address, port } }` from the socket
   * @returns a promise of `{ reply, refusal }`, a KRB-ERROR's bytes, or null
   */
  async routeMessage(bytes: Uint8Array, ctx: any): Promise<any> {
    log.debug("Entering Krb5Home.routeMessage().");
    if (!cells.isMulti()) {
      log.debug("Leaving Krb5Home.routeMessage(). Single-cell.");
      return null;
    }
    let client: Client | null = null;
    try {
      client = await Krb5Home.clientOf(bytes, null);
    } catch (e) {
      // A message that does not decode, or a ticket that will not open here,
      // is the KDC's to refuse in its own words, where it arrived.
      log.debug("Caught in Krb5Home.routeMessage(): " +
                ((e && e.message) || e));
      client = null;
    }
    if (!client) {
      log.debug("Leaving Krb5Home.routeMessage(). Nobody to route by.");
      return null;
    }
    const home: string = await require('../common/cell_routing')
      .homeOf(client.realmId, 'name', client.name);
    if (!home || home === cells.id() || !cells.get(home)) {
      log.debug("Leaving Krb5Home.routeMessage(). Homed here.");
      return null;
    }
    // THE HARD GEOFENCE (#98 D4), the question `relayToHome()` asks for
    // MS-KKDCP: a realm whose law forbids even carrying the traffic is
    // refused here rather than relayed. The policy decides.
    const fenced = Krb5Home.fenceRefusal(client.realmId, home);
    if (fenced) {
      log.debug("Leaving Krb5Home.routeMessage(). Refused by the serve " +
                "policy.");
      return this.refuse(client.realmId, POLICY, fenced, FENCED);
    }
    const t = ctx || {};
    const peer = t.peer || {};
    const transport = t.transport === 'udp' ? 'udp' : 'tcp';
    try {
      const answer = await require('../common/cell_channel').call(home,
        KDC_MESSAGE_OP, {
          message: Buffer.from(bytes).toString('base64'),
          transport: transport,
          address: String(peer.address || ''),
          port: Number(peer.port) || 0
        });
      const reply = Buffer.from(String((answer && answer.reply) || ''),
                                'base64');
      if (!reply.length) {
        throw new Error('cell "' + home + '" answered no reply');
      }
      log.debug("Leaving Krb5Home.routeMessage(). Answered at " + home + ".");
      return { reply: reply, refusal: (answer && answer.refusal) || null };
    } catch (e) {
      log.error(errorCodes.tag('STS-KRB-0207') + 'krb5: a ' + transport +
                ' message for a person homed in cell "' + home + '" could ' +
                'not be answered there: ' +
                String((e && e.message) || e).replace(/\.$/, '') + '. The ' +
                'client is told KDC_ERR_SVC_UNAVAILABLE, fail-closed.');
      log.debug("Leaving Krb5Home.routeMessage(). The home failed.");
      return this.refuse(client.realmId, SVC_UNAVAILABLE, 'STS-KRB-0207',
                         'the KDC could not complete this request; try again');
    }
  }

  /**
   * The `kdc-message` operation, at home: a message another cell received
   * on port 88, answered by this cell's KDC as its own socket would answer
   * it — and never routed again (one hop).
   *
   * @param body - `{ message, transport, address, port }`, the message base64
   * @param ctx - `{ peer }`, the calling cell
   * @returns a promise of `{ reply, refusal }`, the reply base64
   */
  async answerRelayed(body: any, ctx: any): Promise<any> {
    log.debug("Entering Krb5Home.answerRelayed().");
    const b = body || {};
    const bytes = Buffer.from(String(b.message || ''), 'base64');
    if (!bytes.length || !this.kdc) {
      log.debug("Leaving Krb5Home.answerRelayed(). Nothing to answer.");
      throw new Error(errorCodes.tag('STS-KRB-0208') + 'krb5: cell "' +
                      String((ctx && ctx.peer) || '?') + '" relayed ' +
                      (this.kdc ? 'no Kerberos message' : 'a Kerberos ' +
                       'message to a process with no KDC') + '.');
    }
    const reply = await this.kdc.answerMessage(bytes,
      b.transport === 'udp' ? 'udp' : 'tcp',
      { address: String(b.address || ''), port: Number(b.port) || 0 });
    log.debug("Leaving Krb5Home.answerRelayed().");
    return {
      reply: Buffer.from(reply).toString('base64'),
      refusal: this.kdc.refusalOf(reply) || null
    };
  }

  /**
   * Registers `POST /KdcProxy` ahead of the KDC's own. Called by
   * `common/protocol_stack.ts`, just before `krb5_kdc.js` is required.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: any): void {
    log.debug("Entering Krb5Home.registerRoutes().");
    const self = this;
    app.post('/KdcProxy', function (req: any, res: any, next: () => void) {
      self.handle(req, res, next);
    });
    log.debug("Leaving Krb5Home.registerRoutes().");
  }
}

const home = new Krb5Home();

/**
 * Where a Kerberos request over MS-KKDCP or TCP and UDP 88 is answered in a
 * service deployed as cells (#98, #588): its client's home cell. One route,
 * registered ahead of the KDC's, and the KDC's message router, installed
 * from outside, so the KDC itself knows nothing of cells.
 * @namespace
 */
export = {
  Krb5Home: Krb5Home,
  messageOf: Krb5Home.messageOf,
  clientOf: Krb5Home.clientOf,
  KDC_MESSAGE_OP: KDC_MESSAGE_OP,
  registerRoutes: (app: any): void => home.registerRoutes(app),
  install: (kdc: any): boolean => home.install(kdc),
  STANDING_OP: STANDING_OP,
  askHome: (question: any): Promise<any> => home.askHome(question),
  answerStanding: (body: any, ctx: any): Promise<any> =>
    home.answerStanding(body, ctx),
  routeMessage: (bytes: Uint8Array, ctx: any): Promise<any> =>
    home.routeMessage(bytes, ctx),
  answerRelayed: (body: any, ctx: any): Promise<any> =>
    home.answerRelayed(body, ctx)
};
