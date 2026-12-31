// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: client_id_metadata.ts
//
// ===========================================================================
// A CLIENT THAT DESCRIBES ITSELF AT ITS OWN client_id
// (draft-ietf-oauth-client-id-metadata-document-03, #3516).
//
// The client_id is an https URL, and the document there is what a
// registration would have said. This file fetches it, checks it and keeps
// it. `client_id_url.ts` has the rules of the URL and the administrator's
// list, `client_id_document.ts` the rules of the document, and
// `client_id_service.ts` the documents this realm publishes itself.
//
// **A VALID DOCUMENT BECOMES AN ORDINARY APPLICATION ENTRY**
// (`applications.register(…, { document: true })`), as an OpenID Federation
// registration does. So consent, redirect URI matching, key authentication,
// scope policy, the identity assertion grant and an agent's credential all
// work as they do for any client, and none of them knows about documents.
// What is particular to a document is one row per client here: when it was
// fetched, until when it is fresh, and what its keys and redirect URIs were.
//
// **IT IDENTIFIES A CLIENT AND AUTHORIZES NOTHING.** The administrator's
// list accepts it, the realm's policies decide what it may have, and it
// never registers an agent: an `agent_registration` member is dropped.
//
// **ONE GATE AHEAD OF THE CLIENT ENDPOINTS** (`admit()`, a middleware
// `oauth2.ts` registers): every endpoint that reads a client reads it after
// the document is fresh. The client_ids are read UNVERIFIED there. A refusal
// is safe on an unverified name, because it is the name the request asks to
// be served as; an access token's client_id is not one, and is not read.
//
// **SEVERAL REQUESTS, PROCESSES AND NODES AT ONCE.** One process fetches a
// URL once however many requests wait (`flights`). Across processes the
// fetch and the write are one act under `common/registration_lock.ts`'s
// cluster claim, which catches up with the store first and reads the row
// again; whoever does not get the claim waits for the row to appear. The
// whole act runs outside the request's own write unit
// (`writeScope.independent()`): the first request may be refused for a
// reason of its own, and undoing the registration with it would take the
// client away from everybody who waited.
//
// **THE NAME IS CLAIMED TOO, FOR THE WRITE ALONE** (#3618). The claim above
// keeps two readers of one document apart. It says nothing to a writer that
// gives the URL to another application as a name of another kind, a GNAP
// instance identifier or an OpenID Federation client_id. So a registration
// takes the claim every door that names an application takes (#3586,
// `ldap/directory_create_claims.ts`), after the fetch, and decides on what is
// stored once it holds it. **THE ORDER IS THE DOCUMENT, THEN THE NAME**, here
// and at `/admin-api` and over LDAP. A name that cannot be claimed says
// nothing about the document: the client is told to try again, and nothing
// is kept.
//
// **NOTHING BAD IS KEPT** (section 6.2). An error and an invalid document
// are answered and forgotten, except that a row the client already had is
// marked refused, so an unreachable host afterwards cannot bring back a
// document the client has replaced with a bad one.
//
// **A HOST THAT CANNOT BE REACHED IS NOT A CLIENT THAT IS GONE** (section
// 6.1): the last valid document is used for a day, and a client that never
// had one is answered 503, never `invalid_client`.
//
// **WHAT A CHANGE DOES** (section 10.5, and the ticket asks for it defined):
//
//   * A KEY ADDED OR ROTATED WITH OVERLAP changes nothing else: only the
//     keys now published verify an assertion.
//   * EVERY KEY REPLACED, or key authentication given up, means whoever
//     writes the document now cannot be shown to be who wrote it before.
//     Every access and refresh token of the client is revoked and people are
//     asked for consent again.
//   * A REDIRECT URI ADDED, or the NAME changed, asks for consent again: it
//     is not what the person agreed to. A redirect URI removed is refused
//     from then on.
//   * ANOTHER client_id in the document revokes everything (section 6.1).
//   * A client_id THE REALM STOPS ACCEPTING ends everything too
//     (`endDelisted()`), and accepting it again brings nothing back.
//
// **AN END AND A NEW START ARE TWO INSTANTS** (#3426). The end is recorded
// before the new facts are written. WHEN EVERY KEY WAS REPLACED, a process
// that has not heard of it yet may still issue by the old one, and one that
// holds an old set from a `jwks_uri` may for its cache's whole lifetime. So
// the row carries when they were replaced: the client is answered 503 until
// the margin of the end has passed, every token of the old key is refused by
// then, and a process that holds an older set drops it. When the keys stayed
// and the tokens had ended for another reason, the client is good again as
// soon as that is committed.
//
// **EVERY ADDRESS A DOCUMENT NAMES IS CHECKED WHEN IT IS CONNECTED TO**, not
// only when the document is read: a name may answer a public address to the
// one and an internal address to the other. `publicOnly` of
// `federation_http.ts` decides and pins in one step. The documents, logos and
// keys pass it here, the sector identifier and the registration checks in
// `oauth2.ts`, and a later `request_uri`, logout, command or CIBA dial asks
// `applications.dialsPublicOnly()`.
//
// The refusals a caller reads never say what an address resolved to or what
// this service's network answered; the log line does.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import InstanceSlot = require('../common/instance_slot');
import loopSlices = require('../common/loop_slices');
import CommonProperties = require('../common/properties');
import RegistrationLock = require('../common/registration_lock');
import writeScope = require('../persistence/write_scope');
import ClientIdUrl = require('./client_id_url');
import ClientIdDocument = require('./client_id_document');
import ClientIdService = require('./client_id_service');
import OauthOidcProperties = require('./properties');

type Json = any;
type Req = any;
type Res = any;

const LOCK_SCOPE = 'oauth2.client-id-metadata';
const CLEANUP_JOB = 'oauth2.client-id-metadata-cleanup';
const LOGO_PATH = '/web/client-logo/';
// Served as `common/profile_photo.ts` serves a photo, and for its reasons.
const LOGO_POLICY = Object.freeze({ 'style-src': null, 'img-src': null,
                                    sandbox: '' });
// All a client nobody listed may use (`narrow()`).
const UNLISTED_GRANTS = ['authorization_code', 'refresh_token'];
// The fetch's failures that say nothing about the client (section 6.1).
const TRANSIENT_KINDS = ['network', 'timeout', 'unresolved'];
// The members of a document this service would dial later, beside jwks_uri.
const DIALLED = ['jwks_uri', 'sector_identifier_uri', 'request_uris',
                 'backchannel_logout_uri', 'command_endpoint',
                 'backchannel_client_notification_endpoint'];
// Members that are this server's to say, or that a document may not decide.
const DROPPED = ['client_secret', 'client_secret_expires_at',
                 'client_id_issued_at', 'registration_access_token',
                 'registration_client_uri', 'agent_registration'];

// url -> { v, url, fetchedAt, until, digest, credentials, redirects, name,
//          consentAfter, changedAt, refusedAt, refusedCode, logo,
//          ended (its tokens ended and it has not started again), keysAt
//          (when every key was replaced), heldUntil }
const rows = realms.map({ persist: 'oauth2.clientIdDocuments' });
// sha256 of the image -> { type, data (base64), at }
const logos = realms.map({ persist: 'oauth2.clientIdLogos',
                           onDemand: { maxEntries: 100 } });

interface MetadataDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  errorCodes: typeof errorCodes;
  rows: Json;
  logos: Json;
  lock: typeof RegistrationLock;
  // Lazily, because each reaches further than this file may at load.
  applications: () => Json;
  oauth2: () => Json;
  federated: () => Json;
  fedHttp: () => Json;
  clientJwks: () => Json;
  statements: () => Json;
  revocation: () => Json;
  websecurity: () => Json;
  validation: () => Json;
  scheduler: () => Json;
  agents: () => Json;
  audit: () => Json;
  catchUp: () => Promise<void>;
  commit: () => Promise<void>;
  // The claim on an application's name (#3618).
  claimName: (name: string) => Promise<Json>;
  now: () => number;
}

interface Outcome {
  ok: boolean;
  code?: string;
  status?: number;
  error?: string;
  description?: string;
  // The host could not be reached: the client may ask again.
  transient?: boolean;
  [key: string]: Json;
}

/**
 * Discovers a client from its Client ID Metadata Document, and keeps what it
 * found fresh.
 */
class ClientIdMetadata {
  static readonly CLEANUP_JOB = CLEANUP_JOB;
  static readonly LOGO_PATH = LOGO_PATH;

  // The fetches this process has in flight, by realm and URL. It means
  // nothing past the requests waiting on it.
  private readonly flights = new Map<string, Promise<Outcome>>();

  /**
   * Builds an instance over what it depends on.
   *
   * @param deps - the logger, settings, realms, error codes, stores, the
   *   cluster lock, the modules reached lazily and a clock
   */
  constructor(private readonly deps: MetadataDeps) {
    deps.log.debug("Entering ClientIdMetadata.constructor().");
    deps.log.debug("Leaving ClientIdMetadata.constructor().");
  }

  /**
   * Answers the real modules the composition root passes.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): MetadataDeps {
    helpers.log.debug("Entering ClientIdMetadata.defaultDeps().");
    helpers.log.debug("Leaving ClientIdMetadata.defaultDeps().");
    return {
      log: helpers.log, config: config, realms: realms,
      errorCodes: errorCodes, rows: rows, logos: logos,
      lock: RegistrationLock,
      applications: () => require('../common/applications'),
      oauth2: () => require('./oauth2'),
      federated: () => require('../oidfed/oidfed_registration'),
      fedHttp: () => require('../federation/federation_http'),
      clientJwks: () => require('./client_jwks'),
      statements: () => require('./software_statement'),
      revocation: () => require('./authorization_revocation'),
      websecurity: () => require('../common/websecurity'),
      validation: () => require('../common/validation'),
      scheduler: () => require('../cluster/scheduler'),
      agents: () => require('../common/agents'),
      audit: () => require('../common/audit'),
      catchUp: ClientIdMetadata.catchUp,
      commit: ClientIdMetadata.commit,
      claimName: (name) => require('../ldap/directory_create_claims')
        .claimFor({ applicationNames: [name] }),
      now: () => Date.now()
    };
  }

  // Hears what every other process has stored. A store that cannot be asked
  // rejects, and the client is not decided on what this process last heard.
  private static async catchUp(): Promise<void> {
    helpers.log.debug("Entering ClientIdMetadata.catchUp().");
    const store = RegistrationLock.persistence();
    if (store && typeof store.clusterStore === 'function' &&
        store.clusterStore() && typeof store.syncNow === 'function') {
      const state = await store.syncNow();
      if (state && state.caughtUp === false && state.coordinating !== false) {
        helpers.log.debug("Leaving ClientIdMetadata.catchUp(). Behind.");
        throw new Error('the store\'s changes could not be read');
      }
    }
    helpers.log.debug("Leaving ClientIdMetadata.catchUp().");
  }

  // Resolves once what this process wrote is where another can read it.
  private static async commit(): Promise<void> {
    helpers.log.debug("Entering ClientIdMetadata.commit().");
    const store = RegistrationLock.persistence();
    const answers: Json[] =
      store && typeof store.commitThrough === 'function'
        ? [].concat(await store.commitThrough() || []) : [];
    const failed = answers.filter(function (one: Json): boolean {
      return !!(one && one.error);
    })[0];
    if (failed) {
      helpers.log.debug("Leaving ClientIdMetadata.commit(). Failed.");
      throw new Error('the store did not take the write: ' + failed.error);
    }
    helpers.log.debug("Leaving ClientIdMetadata.commit().");
  }

  /**
   * Whether the ambient realm accepts Client ID Metadata Documents.
   *
   * @returns true when it does
   */
  enabled(): boolean {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.enabled().");
    log.debug("Leaving ClientIdMetadata.enabled().");
    return ClientIdUrl.enabled();
  }

  private refuse(code: string, description: string,
                 transient?: boolean): Outcome {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.refuse(). " + code);
    log.debug("Leaving ClientIdMetadata.refuse().");
    return { ok: false, code: code, description: description,
             transient: !!transient,
             error: transient ? 'temporarily_unavailable' : 'invalid_client',
             status: transient ? HttpStatus.SERVICE_UNAVAILABLE
                               : HttpStatus.UNAUTHORIZED };
  }

  // -------------------------------------------------------------------------
  // THE GATE.
  // -------------------------------------------------------------------------
  /**
   * Makes every client a request names, whose client_id is a document's URL,
   * fresh before the endpoint reads it, or says why it is refused.
   *
   * @param req - the request
   * @param ids - the client_ids it names, unverified
   * @param sent - `federation`: the request carries what an OpenID
   *   Federation automatic registration needs; `credential`: it carries a
   *   client authentication; `signIn`: the endpoint is one the authorization
   *   code flow uses, the only flow of a client nobody listed
   * @returns a promise of null, or of the refusal
   */
  async admit(req: Req, ids: string[],
              sent: { federation: boolean; credential: boolean;
                      signIn: boolean }): Promise<Outcome | null> {
    const { log, applications, federated } = this.deps;
    log.debug("Entering ClientIdMetadata.admit().");
    for (const id of ids) {
      if (!ClientIdUrl.looksLike(id)) {
        continue;
      }
      const state = applications().clientDocumentStateOf(id);
      // PRE-REGISTERED (sections 9.1 and 9.2): an ordinary client whose
      // name happens to be a URL, and never fetched.
      if (state === 'other') {
        continue;
      }
      const accepted = ClientIdUrl.accepts(id) && state !== 'spelling';
      const unlisted = accepted && ClientIdUrl.unlisted(id);
      // An OpenID Federation Entity Identifier is an https URL too. One no
      // administrator listed as a document, in a request that carries the
      // proof automatic registration asks for, is left to the endpoint.
      if ((!accepted || (unlisted && state === 'none')) && sent.federation &&
          federated().wants(req, id)) {
        continue;
      }
      const problem = ClientIdUrl.problem(id);
      if (problem) {
        log.debug("Leaving ClientIdMetadata.admit(). Not a valid URL.");
        return this.refuse('STS-OAUTH-1100', 'This client_id is not a ' +
                           'valid Client Identifier URL: ' + problem + '.');
      }
      if (!accepted) {
        log.debug("Leaving ClientIdMetadata.admit(). Not accepted.");
        return this.refuse('STS-OAUTH-1101', 'This authorization server ' +
                           'does not accept this client_id.');
      }
      // A CLIENT NOBODY LISTED ACTS ONLY FOR A PERSON WHO WAS ASKED (#3716):
      // the code flow, the refresh of what it gave, and the revocation of
      // either. `narrow()` holds its grants to the same two.
      if (unlisted && !sent.signIn) {
        log.debug("Leaving ClientIdMetadata.admit(). Not for a client " +
                  "nobody listed.");
        return this.refuse('STS-OAUTH-1136', 'This client may use the ' +
                           'authorization code flow only.');
      }
      const got = await this.ensure(req, id);
      if (!got.ok) {
        log.debug("Leaving ClientIdMetadata.admit(). " + got.code);
        return got;
      }
      // SECTION 5: a client whose method is `none` that sends client
      // authentication MUST be refused, in every mode.
      const row = this.deps.rows.get(id) || {};
      if (Number(row.heldUntil) > this.deps.now()) {
        log.debug("Leaving ClientIdMetadata.admit(). Its keys were replaced " +
                  "a moment ago.");
        return this.refuse('STS-OAUTH-1117', 'Every key of this client was ' +
                           'replaced. Try again in a minute.', true);
      }
      const client = applications().clientConfigOf(id);
      if (Number(row.keysAt) > 0 && client.jwks_uri) {
        this.deps.clientJwks().forgetOlder(client.jwks_uri,
                                           Number(row.keysAt));
      }
      if (sent.credential &&
          String(client.token_endpoint_auth_method) === 'none') {
        log.debug("Leaving ClientIdMetadata.admit(). A public client " +
                  "authenticated.");
        return this.refuse('STS-OAUTH-1115', 'The document at this ' +
                           'client_id declares no client authentication ' +
                           'method this server uses, and the request ' +
                           'carries client authentication.');
      }
    }
    log.debug("Leaving ClientIdMetadata.admit(). Admitted.");
    return null;
  }

  // Is the row good to use without asking? The expiry is checked here, at
  // the read, whenever the clean-up last ran.
  private fresh(url: string): boolean {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.fresh().");
    const row = this.deps.rows.get(url);
    const out = !!row && !row.refusedAt && !row.ended &&
      Number(row.until) > this.deps.now() &&
      // What it may do differs with whether somebody listed it, so a change
      // of that is read again at once.
      !!row.unlisted === ClientIdUrl.unlisted(url) &&
      this.deps.applications().clientDocumentStateOf(url) === 'document';
    log.debug("Leaving ClientIdMetadata.fresh(). " + out);
    return out;
  }

  /**
   * Makes one accepted client's document fresh, fetching it when it is not.
   *
   * @param req - the request
   * @param url - the client_id
   * @returns a promise of `{ ok }` or of a refusal
   */
  ensure(req: Req, url: string): Promise<Outcome> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering ClientIdMetadata.ensure().");
    if (this.fresh(url)) {
      log.debug("Leaving ClientIdMetadata.ensure(). Fresh.");
      return Promise.resolve({ ok: true });
    }
    const key = String(realms.currentId() || '') + '\n' + url;
    let flight = this.flights.get(key);
    if (!flight) {
      const run = async function (): Promise<Outcome> {
        try {
          return await self.refresh(req, url);
        } catch (e) {
          log.error(self.deps.errorCodes.tag('STS-OAUTH-1119') + 'oauth2: ' +
                    'the Client ID Metadata Document ' + url + ' could not ' +
                    'be processed: ' + ((e && e.stack) || e));
          return self.refuse('STS-OAUTH-1119', 'This client could not be ' +
                             'read just now.', true);
        } finally {
          self.flights.delete(key);
        }
      };
      // The entry is made before the work begins, so a second request on the
      // next turn finds it.
      flight = new Promise<Outcome>(function (resolve): void {
        writeScope.independent(function (): void {
          setImmediate(function (): void {
            resolve(run());
          });
        });
      });
      this.flights.set(key, flight);
    }
    log.debug("Leaving ClientIdMetadata.ensure(). Fetching.");
    return flight;
  }

  // One process at a time, whichever node it is on. One that does not get
  // the claim looks for the winner's row, and tries for the claim again: the
  // winner may have failed, which leaves nothing to find.
  private async refresh(req: Req, url: string): Promise<Outcome> {
    const { log, lock, now } = this.deps;
    const self = this;
    log.debug("Entering ClientIdMetadata.refresh().");
    const deadline = now() + OauthOidcProperties.CLIENT_DOCUMENT_WAIT_MS;
    // A DIGEST, because the lock folds the case of a name and a URL's path
    // has two.
    const name = stsCrypto.sha256Hex(Buffer.from(url, 'utf8'));
    for (;;) {
      const got: Json = await lock.withLock(name, function (): Promise<Json> {
        return self.fetchAndApply(req, url);
      }, LOCK_SCOPE);
      if (!got.locked) {
        log.debug("Leaving ClientIdMetadata.refresh().");
        return got;
      }
      if (this.fresh(url)) {
        log.debug("Leaving ClientIdMetadata.refresh(). Fetched elsewhere.");
        return { ok: true };
      }
      if (got.locked !== 'busy' || now() >= deadline) {
        log.debug("Leaving ClientIdMetadata.refresh(). No claim.");
        return this.refuse('STS-OAUTH-1114', 'This client is being read by ' +
                           'another request. Try again.', true);
      }
      await new Promise(function (resolve): void {
        setTimeout(resolve, OauthOidcProperties.CLIENT_DOCUMENT_POLL_MS);
      });
    }
  }

  private async fetchAndApply(req: Req, url: string): Promise<Outcome> {
    const { log, rows, config, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.fetchAndApply(). " + url);
    if (this.fresh(url)) {
      log.debug("Leaving ClientIdMetadata.fetchAndApply(). Just fetched.");
      return { ok: true };
    }
    const row = rows.get(url) || null;
    // Clients nobody listed may fill only a share of the limit, so they can
    // never keep out the ones an administrator chose.
    const most = Number(config.value('oauth2.clientIdMetadataMaxClients')) *
      (ClientIdUrl.unlisted(url)
        ? OauthOidcProperties.CLIENT_DOCUMENT_UNLISTED_SHARE : 1);
    if (!row && rows.size >= most) {
      log.debug("Leaving ClientIdMetadata.fetchAndApply(). Full.");
      return this.told(url, this.refuse('STS-OAUTH-1113', 'This ' +
        'authorization server accepts no more clients of this kind.', true),
        'oauth2.clientIdMetadataMaxClients is reached');
    }
    // AT THE BOUND ON THE RECORD OF ENDS (#3426), as for RFC 7591: this is a
    // client registering itself, so a new one waits until the sweep has
    // removed some. One already registered is only made fresh.
    if (applications().tokenEndsFull() &&
        applications().clientDocumentStateOf(url) !== 'document') {
      log.debug("Leaving ClientIdMetadata.fetchAndApply(). The records of " +
                "ends are full.");
      return this.refuse('STS-REG-0386', 'This realm takes no new ' +
                         'registration now. Try again later.', true);
    }
    const read = await this.read(req, url);
    if (!read.ok) {
      const kept = this.afterFailure(url, row, read,
        applications().clientDocumentStateOf(url) === 'document');
      log.debug("Leaving ClientIdMetadata.fetchAndApply(). " +
                (kept.ok ? 'The last document is used.' : 'Refused.'));
      return kept;
    }
    const out = await this.apply(url, read);
    log.debug("Leaving ClientIdMetadata.fetchAndApply(). ok=" + out.ok);
    return out;
  }

  // Logs a refusal for the operator, with what the caller is not told.
  private told(url: string, refusal: Outcome, why: string): Outcome {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ClientIdMetadata.told().");
    log.warn(errorCodes.tag(String(refusal.code)) + 'oauth2: the Client ID ' +
             'Metadata Document ' + url + ' was not used: ' + why);
    log.debug("Leaving ClientIdMetadata.told().");
    return refusal;
  }

  // What a failed fetch does to a client that had a valid document.
  private afterFailure(url: string, row: Json, read: Outcome,
                       registered: boolean): Outcome {
    const { log, rows, now, config, revocation } = this.deps;
    log.debug("Entering ClientIdMetadata.afterFailure(). " + read.code);
    if (!row) {
      log.debug("Leaving ClientIdMetadata.afterFailure(). Nothing held.");
      return read;
    }
    const at = now();
    if (read.transient) {
      const usable = registered && !row.refusedAt && !row.ended &&
        !!row.unlisted === ClientIdUrl.unlisted(url) &&
        at - Number(row.fetchedAt) <
          OauthOidcProperties.CLIENT_DOCUMENT_STALE_MS;
      if (usable) {
        rows.set(url, Object.assign({}, row, {
          until: at + OauthOidcProperties.CLIENT_DOCUMENT_RETRY_MS }));
      }
      log.debug("Leaving ClientIdMetadata.afterFailure(). usable=" + usable);
      return usable ? { ok: true, stale: true } : read;
    }
    if (!row.refusedAt) {
      const revoke = read.code === 'STS-OAUTH-1107' ||
        config.value('oauth2.clientIdMetadataRevokeOnRefusal') === true;
      // Marked only once its tokens are gone, so a revocation that failed is
      // tried again by the next request.
      if (!revoke || revocation().clientDocumentChanged(url,
          'the client\'s metadata document was refused')) {
        rows.set(url, Object.assign({}, row, {
          until: 0, refusedAt: at, refusedCode: read.code,
          ended: revoke || !!row.ended }));
      }
    }
    log.debug("Leaving ClientIdMetadata.afterFailure(). Refused.");
    return read;
  }

  // -------------------------------------------------------------------------
  // THE FETCH, AND EVERY CHECK OF WHAT CAME BACK. It writes nothing.
  // -------------------------------------------------------------------------
  private async read(req: Req, url: string): Promise<Outcome> {
    const { log, config, clientJwks, validation, statements,
            oauth2 } = this.deps;
    log.debug("Entering ClientIdMetadata.read(). " + url);
    const least = Number(config.value('oauth2.clientIdMetadataMinCacheS'));
    const greatest = Number(config.value('oauth2.clientIdMetadataMaxCacheS'));
    const own = ClientIdService.at(url);
    let document: Json = own ? own.document : null;
    let lifetimeS = Math.min(least, greatest);
    if (!own) {
      const got = await this.fetchDocument(req, url);
      if (!got.ok) {
        log.debug("Leaving ClientIdMetadata.read(). Not fetched.");
        return got;
      }
      document = ClientIdDocument.parse(got.contentType, got.body);
      lifetimeS = ClientIdDocument.lifetimeS(got.headers, least, greatest);
    }
    const shape = document
      ? validation().checkDocument(document, 'client metadata document')
      : { ok: false, detail: 'it is not a JSON object served as ' +
                             'application/json' };
    if (!shape.ok) {
      log.debug("Leaving ClientIdMetadata.read(). Not a document.");
      return this.told(url, this.refuse('STS-OAUTH-1106', 'What is at this ' +
        'client_id is not a Client ID Metadata Document.'), shape.detail);
    }
    if (document.client_id !== url) {
      log.debug("Leaving ClientIdMetadata.read(). Another client_id.");
      return this.told(url, this.refuse('STS-OAUTH-1107', 'The document at ' +
        'this client_id does not name this client_id.'),
        'its client_id is ' + JSON.stringify(document.client_id));
    }
    let problem = ClientIdDocument.secretProblem(document) ||
      this.confusion(req, url);
    if (problem) {
      log.debug("Leaving ClientIdMetadata.read(). " + problem.code);
      return this.invalid(url, problem.code, problem.why);
    }
    // A SOFTWARE STATEMENT (section 4.3) is verified as a registration's is:
    // a trusted publisher's claims win over the document's.
    const resolved = await statements().resolve(document,
      { base: oauth2().asBaseOf(req) });
    if (!resolved.ok) {
      log.debug("Leaving ClientIdMetadata.read(). The statement.");
      return this.invalid(url, 'STS-OAUTH-1112',
                          String(resolved.description || resolved.why ||
                                 'its software statement was refused'));
    }
    const metadata = Object.assign({}, resolved.metadata,
                                   { client_id: url });
    DROPPED.forEach(function (name: string): void {
      delete metadata[name];
    });
    const able = oauth2().documentCapabilities(req);
    const chosen = ClientIdDocument.methodsOf(metadata, able.methods);
    problem = ClientIdDocument.secretProblem(metadata) || chosen.problem ||
      this.narrow(metadata, able, ClientIdUrl.unlisted(url)) ||
      this.redirectProblem(url, metadata, !!own) ||
      await this.addressProblem(metadata);
    if (problem) {
      log.debug("Leaving ClientIdMetadata.read(). " + problem.code);
      return this.invalid(url, problem.code, problem.why);
    }
    metadata.token_endpoint_auth_method = chosen.methods[0];
    metadata.token_endpoint_auth_methods = chosen.methods;
    delete metadata.token_endpoint_auth_methods_supported;
    const record = await oauth2().documentClientRecord(req, url, metadata);
    if (!record.ok) {
      log.debug("Leaving ClientIdMetadata.read(). The registration.");
      return this.invalid(url, 'STS-OAUTH-1112', record.description);
    }
    let jwks: Json = metadata.jwks || null;
    if (!jwks && metadata.jwks_uri) {
      const keys = await clientJwks().ensure(String(metadata.jwks_uri), '',
                                             true);
      jwks = keys.ok ? keys.jwks : null;
    }
    const name = String(metadata.client_name || '');
    log.debug("Leaving ClientIdMetadata.read(). Valid.");
    return { ok: true, record: record.record, statement: resolved.statement,
             lifetimeS: lifetimeS, name: name,
             credentials: ClientIdDocument.credentialsOf(metadata,
               chosen.methods, jwks),
             // Its keys are at an address that did not answer.
             unread: !jwks && !!metadata.jwks_uri,
             redirects: ClientIdMetadata.listed(metadata.redirect_uris),
             logoUri: typeof metadata.logo_uri === 'string'
               ? metadata.logo_uri : '' };
  }

  // A member that is one value or a list of them, as strings.
  private static listed(value: Json): string[] {
    helpers.log.debug("Entering ClientIdMetadata.listed().");
    helpers.log.debug("Leaving ClientIdMetadata.listed().");
    return value === undefined || value === null ? []
      : ([] as Json[]).concat(value).map(String);
  }

  private invalid(url: string, code: string, why: string): Outcome {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.invalid(). " + code);
    log.debug("Leaving ClientIdMetadata.invalid().");
    return this.told(url, this.refuse(code, 'The document at this ' +
      'client_id cannot be used: ' + why.replace(/\.$/, '') + '.'), why);
  }

  // The document over the wire: `fetchPublished()`'s rules, and the realm's
  // own size limit, a short time limit, and public addresses only.
  private async fetchDocument(req: Req, url: string): Promise<Outcome> {
    const { log, config, fedHttp, websecurity } = this.deps;
    log.debug("Entering ClientIdMetadata.fetchDocument().");
    const host = new URL(url).host;
    const most = OauthOidcProperties.CLIENT_DOCUMENT_HOST_LIMIT;
    // Anybody may name a client nobody listed, and a host costs its owner
    // nothing, so those are counted by who asks as well.
    const unlisted = ClientIdUrl.unlisted(url);
    const allowed = await websecurity().attemptShared('client-id-document',
      req, host, { identity: most, address: unlisted
        ? OauthOidcProperties.CLIENT_DOCUMENT_UNLISTED_LIMIT
        : Number.MAX_SAFE_INTEGER,
                   identityOnly: !unlisted, windowS: 60,
                   code: 'STS-OAUTH-1114' });
    if (!allowed.ok) {
      log.debug("Leaving ClientIdMetadata.fetchDocument(). Rate limited.");
      return this.told(url, this.refuse('STS-OAUTH-1114', 'This client ' +
        'cannot be read just now. Try again.', true),
        host + ' was asked for ' + most + ' documents in a minute');
    }
    // AND THE REALM'S OWN CEILING FOR THEM (#3716), after the two above so
    // that a request they refused spends none of it: a caller may use many
    // addresses and a publisher many hosts, and this is the bound on what
    // the realm fetches for clients nobody listed. Counted like the two above
    // (`attemptShared()`): in the window every node shares where the store is
    // shared, one atomic count per attempt, so many workers and nodes at once
    // are refused at the ceiling; where no store is shared, in this
    // process's buckets, as the two limits above are, since such a service
    // has no second node to share a count with.
    if (unlisted) {
      const ceiling = Number(config.value(
        'oauth2.clientIdMetadataUnlistedPerMinute'));
      const realmWide = await websecurity().attemptShared(
        'client-id-document-realm', req,
        'realm ' + String(realms.currentId() || ''),
        { identity: ceiling, identityOnly: true, windowS: 60,
          code: 'STS-OAUTH-1137' });
      if (!realmWide.ok) {
        log.debug("Leaving ClientIdMetadata.fetchDocument(). The realm's " +
                  "ceiling.");
        return this.told(url, this.refuse('STS-OAUTH-1137', 'This client ' +
          'cannot be read just now. Try again.', true),
          'this realm fetched ' + ceiling + ' documents of unlisted clients ' +
          'in a minute');
      }
    }
    const got = await fedHttp().fetchPublished(url, {
      accept: 'application/json',
      maxBytes: Number(config.value('oauth2.clientIdMetadataMaxBytes')),
      timeoutMs: OauthOidcProperties.CLIENT_DOCUMENT_FETCH_MS,
      deadlineMs: OauthOidcProperties.CLIENT_DOCUMENT_FETCH_MS,
      publicOnly: this.publicOnly() });
    if (got.ok && got.status === HttpStatus.OK) {
      log.debug("Leaving ClientIdMetadata.fetchDocument(). Fetched.");
      return { ok: true, body: got.body, contentType: got.contentType,
               headers: got.headers || {} };
    }
    const why = String(got.why || 'it answered ' + got.status);
    const status = Number(got.status) || 0;
    if (TRANSIENT_KINDS.indexOf(got.kind) >= 0 ||
        status >= HttpStatus.INTERNAL_SERVER_ERROR ||
        status === HttpStatus.TOO_MANY_REQUESTS ||
        status === HttpStatus.REQUEST_TIMEOUT) {
      log.debug("Leaving ClientIdMetadata.fetchDocument(). Transient.");
      return this.told(url, this.refuse('STS-OAUTH-1102', 'The document at ' +
        'this client_id could not be fetched just now. Try again.', true),
        why);
    }
    const code = got.kind === 'redirect' ? 'STS-OAUTH-1103'
      : got.kind === 'too-large' ? 'STS-OAUTH-1104'
      : status ? 'STS-OAUTH-1106' : 'STS-OAUTH-1105';
    const said = got.kind === 'redirect'
      ? 'its address redirects, and a redirect is not followed'
      : got.kind === 'too-large' ? 'it is too large'
      : status ? 'its address answered ' + status
      : 'this authorization server may not fetch it';
    log.debug("Leaving ClientIdMetadata.fetchDocument(). " + code);
    return this.told(url, this.refuse(code, 'The document at this ' +
      'client_id cannot be used: ' + said + '.'), why);
  }

  private publicOnly(): boolean {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.publicOnly().");
    log.debug("Leaving ClientIdMetadata.publicOnly().");
    return ClientIdUrl.publicOnly();
  }

  // SECTION 10.1: a client_id that is also an authorization server's or a
  // resource server's identifier would make `aud`, `iss` and `client_id`
  // ambiguous in every token that names it.
  private confusion(req: Req, url: string): Json {
    const { log, oauth2, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.confusion().");
    const server = oauth2();
    let found = '';
    if (url === server.issuerOf(server.asBaseOf(req)) ||
        url === server.issuerOf(helpers.baseUrlOf(req))) {
      found = 'this authorization server\'s issuer';
    } else {
      const audience = applications().forAudience(url) ||
        applications().forPermissionBase(url);
      if (audience && String(audience.identifier) !== url) {
        found = 'a resource server of this realm';
      } else if (require('../federation/federation').list()
        .some(function (one: Json): boolean {
          return String(one.fedRole) === 'service-provider' &&
                 String(one.fedPeer || '') === url;
        }) || require('./authorization_servers').list()
        .some(function (one: Json): boolean {
          const trusted = require('./authorization_servers')
            .resourceAuthorization(one.id);
          return ((trusted && trusted.issuers) || [])
            .some(function (issuer: Json): boolean {
              return issuer.issuer === url;
            });
        })) {
        found = 'an authorization server this realm trusts';
      }
    }
    log.debug("Leaving ClientIdMetadata.confusion(). " + (found || 'None.'));
    return found ? { code: 'STS-OAUTH-1100',
                     why: 'the same URL identifies ' + found } : null;
  }

  // SECTION 6: the grant and response types this server and the client both
  // have, written back to the metadata. An empty intersection is refused.
  // A client nobody listed has the code flow and its refresh, and no other
  // grant it asks for: each of the others issues with no person asked, or
  // asks one some other way than the consent page.
  private narrow(metadata: Json, able: Json, unlisted: boolean): Json {
    const { log, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.narrow().");
    const asked = applications().grantsAndResponseTypesOf(metadata);
    const canonical = function (type: string): string {
      return String(type).split(/\s+/).filter(Boolean).sort().join(' ');
    };
    const grants: string[] = asked.grant_types.filter(function (one: string) {
      return able.grants.indexOf(one) >= 0 &&
        (!unlisted || UNLISTED_GRANTS.indexOf(one) >= 0);
    });
    const known = able.responses.map(canonical);
    const code = grants.indexOf('authorization_code') >= 0;
    const implicit = grants.indexOf('implicit') >= 0;
    const responses: string[] = asked.response_types.filter(
      function (one: string): boolean {
        const parts = one.split(' ');
        return known.indexOf(one) >= 0 && (!unlisted || one === 'code') &&
          (parts.indexOf('code') < 0 || code) &&
          (parts.every(function (part: string): boolean {
            return part === 'code' || part === 'none';
          }) || implicit);
      });
    if (!grants.length || (unlisted && !code) ||
        (asked.response_types.length && !responses.length)) {
      log.debug("Leaving ClientIdMetadata.narrow(). Nothing in common.");
      return { code: 'STS-OAUTH-1111',
               why: 'this server supports none of its ' +
                    (grants.length && (code || !unlisted)
                      ? 'response_types' : 'grant_types') };
    }
    metadata.grant_types = grants;
    // Written out: a client that declares none is held to none.
    metadata.response_types = unlisted ? ['code'] : responses;
    log.debug("Leaving ClientIdMetadata.narrow().");
    return null;
  }

  // SECTIONS 4.2 AND 10.2. A client that never uses a redirect needs none.
  private redirectProblem(url: string, metadata: Json, own: boolean): Json {
    const { log, config } = this.deps;
    log.debug("Entering ClientIdMetadata.redirectProblem().");
    const uris = metadata.redirect_uris;
    const redirects = metadata.grant_types.some(function (one: string) {
      return one === 'authorization_code' || one === 'implicit';
    });
    let problem: Json = null;
    if ((uris !== undefined && !Array.isArray(uris)) ||
        (redirects && !(uris && uris.length))) {
      problem = { code: 'STS-OAUTH-1112',
                  why: 'it registers no redirect_uris' };
    } else if (!own && uris &&
        config.value('oauth2.clientIdMetadataSameOriginRedirects') === true) {
      const origin = new URL(url).origin;
      if (!uris.every(function (one: Json): boolean {
        try {
          return new URL(String(one)).origin === origin;
        } catch (e) {
          log.debug("Caught in ClientIdMetadata.redirectProblem(): " +
                    ((e && e.message) || e));
          return false;
        }
      })) {
        problem = { code: 'STS-OAUTH-1116',
                    why: 'one of its redirect_uris is not on the origin of ' +
                         'its client_id' };
      }
    }
    log.debug("Leaving ClientIdMetadata.redirectProblem().");
    return problem;
  }

  // SECTION 10.7 covers every URL in the document, not only its own. A URL
  // this service would dial at a special-use address refuses the document;
  // `security.outboundAllowedHosts` is asked again at each dial.
  private async addressProblem(metadata: Json): Promise<Json> {
    const { log, fedHttp } = this.deps;
    log.debug("Entering ClientIdMetadata.addressProblem().");
    if (!this.publicOnly()) {
      log.debug("Leaving ClientIdMetadata.addressProblem(). Allowed.");
      return null;
    }
    const hosts: string[] = [];
    DIALLED.forEach(function (name: string): void {
      ClientIdMetadata.listed(metadata[name]).forEach(function (raw: string) {
        try {
          const host = new URL(raw).hostname;
          if (host && hosts.indexOf(host) < 0) {
            hosts.push(host);
          }
        } catch (e) {
          // Not a URL: the registration checks refuse it by name.
          log.debug("Caught in ClientIdMetadata.addressProblem(): " +
                    ((e && e.message) || e));
        }
      });
    });
    const vetted = await Promise.all(hosts.map(function (host: string) {
      return fedHttp().vetHost(host, { publicOnly: true });
    }));
    const bad = vetted.some(function (one: Json): boolean {
      return !one.ok && one.kind === 'special-use';
    });
    log.debug("Leaving ClientIdMetadata.addressProblem(). " + bad);
    return bad ? { code: 'STS-OAUTH-1105',
                   why: 'a URL in it is not at a public address' } : null;
  }

  // Hears what the other processes stored, or says why the client is not
  // decided on.
  private async behind(url: string): Promise<Outcome | null> {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.behind().");
    try {
      await this.deps.catchUp();
    } catch (e) {
      log.debug("Caught in ClientIdMetadata.behind(): " +
                ((e && (e as Error).message) || e));
      log.debug("Leaving ClientIdMetadata.behind(). Not caught up.");
      return this.told(url, this.refuse('STS-OAUTH-1114', 'This client ' +
        'cannot be read just now. Try again.', true),
        String((e && (e as Error).message) || e));
    }
    log.debug("Leaving ClientIdMetadata.behind(). Caught up.");
    return null;
  }

  // A valid document, written. Only a registration needs the name (#3618): a
  // document that says what it said is an update of the row alone. The claim
  // may be waited for, so what is stored is heard again once it is held.
  private async apply(url: string, read: Outcome): Promise<Outcome> {
    const { log, rows, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.apply(). " + url);
    let late = await this.behind(url);
    if (late) {
      log.debug("Leaving ClientIdMetadata.apply(). Not caught up.");
      return late;
    }
    // The issue time is not the document's, and would differ every time.
    const said = Object.assign({}, read.record);
    delete said.client_id_issued_at;
    const digest = stsCrypto.sha256Hex(Buffer.from(JSON.stringify(said),
                                                   'utf8'));
    if ((rows.get(url) || {}).digest === digest &&
        applications().clientDocumentStateOf(url) === 'document') {
      log.debug("Leaving ClientIdMetadata.apply(). It says what it said.");
      return this.write(url, read, digest, null);
    }
    const name = await this.deps.claimName(url);
    if (!name.ok) {
      log.debug("Leaving ClientIdMetadata.apply(). Its name is claimed.");
      return this.told(url, this.refuse('STS-OAUTH-1114', 'This client ' +
        'cannot be registered just now. Try again.', true),
        'its name could not be claimed (' + name.reason + ')');
    }
    try {
      late = await this.behind(url);
      const out = late || await this.write(url, read, digest, name);
      log.debug("Leaving ClientIdMetadata.apply(). ok=" + out.ok);
      return out;
    } finally {
      // Given back however this ended. After a registration `write()` has
      // settled it already, and the first answer counts.
      name.settle(false);
    }
  }

  // -------------------------------------------------------------------------
  // The comparison with the last document and every write are one synchronous
  // step, inside the lock, on what every process had stored when it began:
  // the fetch took a while, and an administrator may have registered the
  // client meanwhile. `name` is the claim on its name, null where nothing is
  // registered.
  // -------------------------------------------------------------------------
  private async write(url: string, read: Outcome, digest: string,
                      name: Json): Promise<Outcome> {
    const { log, rows, applications, now, revocation, config } = this.deps;
    log.debug("Entering ClientIdMetadata.write(). " + url);
    const row = rows.get(url) || null;
    const at = now();
    const held = !!row &&
      applications().clientDocumentStateOf(url) === 'document';
    const before: Json = row || { credentials: [], redirects: [], name: '' };
    const credentials: string[] = read.unread && !read.credentials.length
      ? before.credentials : read.credentials;
    const replaced = !!before.credentials.length &&
      !credentials.some(function (one: string): boolean {
        return before.credentials.indexOf(one) >= 0;
      });
    const different = !held || replaced || before.name !== read.name ||
      read.redirects.some(function (one: string): boolean {
        return before.redirects.indexOf(one) < 0;
      });
    if (replaced && !revocation().clientDocumentChanged(url,
        'the client\'s key was replaced')) {
      log.debug("Leaving ClientIdMetadata.write(). Not revoked.");
      return this.refuse('STS-OAUTH-1117', 'This client cannot be served ' +
                         'just now. Try again.', true);
    }
    if (!held || before.digest !== digest) {
      const stored = applications().register(url, read.record, {
        document: true, softwareStatement: read.statement });
      if (!stored) {
        log.debug("Leaving ClientIdMetadata.write(). Not stored.");
        return this.told(url, this.refuse('STS-OAUTH-1112', 'This client ' +
          'could not be registered.'), 'the application register did not ' +
          'store it');
      }
      // Given back as the entry commits, and not held for the logo.
      if (name) {
        name.settle(true);
      }
    }
    // An `iat` is a whole second, so a token of the first one after the
    // margin would read as issued before it: a second more.
    const heldUntil = replaced ? now() + CommonProperties.TOKEN_END_MARGIN_MS +
      OauthOidcProperties.IAT_GRAIN_MS : 0;
    const next = { v: 1, url: url, fetchedAt: at,
                   until: at + read.lifetimeS * 1000, digest: digest,
                   credentials: credentials, redirects: read.redirects,
                   name: read.name,
                   consentAfter: different ? at
                                           : Number(before.consentAfter) || 0,
                   unlisted: ClientIdUrl.unlisted(url),
                   changedAt: different || before.digest !== digest
                     ? at : Number(before.changedAt) || at,
                   refusedAt: 0, refusedCode: '',
                   ended: !replaced && !!before.ended,
                   keysAt: replaced ? at : Number(before.keysAt) || 0,
                   heldUntil: heldUntil ||
                              Number(before.heldUntil) || 0,
                   logo: String(before.logo || ''),
                   logoUri: String(before.logoUri || '') };
    rows.set(url, next);
    if (next.ended) {
      // Not fresh until this is done, so a commit that fails is tried again
      // by the next request and nothing is issued in between.
      try {
        await this.deps.commit();
      } catch (e) {
        log.debug("Caught in ClientIdMetadata.write(): " +
                  ((e && (e as Error).message) || e));
        log.debug("Leaving ClientIdMetadata.write(). Not committed.");
        return this.told(url, this.refuse('STS-OAUTH-1117', 'This client ' +
          'cannot be served just now. Try again.', true),
          String((e && (e as Error).message) || e));
      }
      applications().clientRegisteredAgain(url);
      next.ended = false;
      rows.set(url, Object.assign({}, next));
    }
    if (config.value('oauth2.clientIdMetadataLogos') === true &&
        ClientIdUrl.reviewed(url) && !ClientIdService.at(url) &&
        (read.logoUri !== next.logoUri || !next.logo ||
         before.digest !== digest)) {
      const logo = read.logoUri ? await this.fetchLogo(read.logoUri) : '';
      rows.set(url, Object.assign({}, next, { logo: logo,
                                              logoUri: read.logoUri }));
    }
    log.debug("Leaving ClientIdMetadata.write(). Registered.");
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // THE LOGO (section 10.9): fetched here, held to be an image from its own
  // bytes, rewritten without its metadata, and served from this origin. One
  // that cannot be had is no logo and no error.
  // -------------------------------------------------------------------------
  private async fetchLogo(uri: string): Promise<string> {
    const { log, fedHttp, logos, now } = this.deps;
    log.debug("Entering ClientIdMetadata.fetchLogo().");
    const got = await fedHttp().fetchPublished(uri, {
      accept: 'image/png, image/jpeg, image/webp',
      maxBytes: OauthOidcProperties.CLIENT_LOGO_BYTES,
      timeoutMs: OauthOidcProperties.CLIENT_DOCUMENT_FETCH_MS,
      deadlineMs: OauthOidcProperties.CLIENT_DOCUMENT_FETCH_MS,
      publicOnly: this.publicOnly() });
    if (!got.ok || got.status !== HttpStatus.OK) {
      log.warn('oauth2: the logo ' + uri + ' was not copied: ' +
               (got.why || got.status));
      log.debug("Leaving ClientIdMetadata.fetchLogo(). Not fetched.");
      return '';
    }
    const branding = require('../common/branding').Branding ||
                     require('../common/branding');
    const seen = branding.sniff(got.body);
    const most = OauthOidcProperties.CLIENT_LOGO_SIDE;
    const clean = seen.type && seen.width > 0 && seen.height > 0 &&
      seen.width <= most && seen.height <= most
      ? require('../common/image_metadata').stripped(got.body, seen.type)
      : null;
    const scan = require('../common/malware_scan');
    if (!clean || (scan.enabled() && !(await scan.scan(clean)).clean)) {
      log.warn('oauth2: the logo ' + uri + ' was not copied: it is not a ' +
               'clean PNG, JPEG or WebP image of at most ' + most +
               ' pixels a side.');
      log.debug("Leaving ClientIdMetadata.fetchLogo(). Not an image.");
      return '';
    }
    const id = stsCrypto.sha256Hex(clean);
    logos.set(id, { type: seen.type, data: clean.toString('base64'),
                    at: now() });
    log.debug("Leaving ClientIdMetadata.fetchLogo(). Kept.");
    return id;
  }

  // -------------------------------------------------------------------------
  // WHAT THE REST OF THE SERVICE ASKS.
  // -------------------------------------------------------------------------
  /**
   * The instant before which a person's consent to a client no longer
   * counts, because the client is not what they agreed to.
   *
   * @param clientId - the client
   * @returns epoch milliseconds, rounded down to the second a consent is
   *   stamped with; 0 for any other client
   */
  consentAfter(clientId: string): number {
    const { log, rows } = this.deps;
    log.debug("Entering ClientIdMetadata.consentAfter().");
    const row = ClientIdUrl.looksLike(clientId) ? rows.get(clientId) : null;
    log.debug("Leaving ClientIdMetadata.consentAfter().");
    return row ? Math.floor(Number(row.consentAfter || 0) / 1000) * 1000 : 0;
  }

  /**
   * Whether every redirect URI a document registers is on the person's own
   * machine. Its client_id then proves nothing about who receives the
   * answer: any program there can claim the client_id and listen (the Model
   * Context Protocol's *localhost redirect URI risks*).
   *
   * @param redirects - the redirect URIs
   * @returns true when there is one and all are loopback addresses
   */
  static loopbackOnly(redirects: unknown): boolean {
    helpers.log.debug("Entering ClientIdMetadata.loopbackOnly().");
    const uris = ClientIdMetadata.listed(redirects);
    const out = uris.length > 0 && uris.every(function (one: string) {
      try {
        const host = new URL(one).hostname.replace(/\.$/, '');
        return host === 'localhost' || host.endsWith('.localhost') ||
          host === '[::1]' || /^127(\.\d+){3}$/.test(host);
      } catch (e) {
        helpers.log.debug("Caught in ClientIdMetadata.loopbackOnly(): " +
                          ((e && e.message) || e));
        return false;
      }
    });
    helpers.log.debug("Leaving ClientIdMetadata.loopbackOnly(). " + out);
    return out;
  }

  /**
   * The origins a page of a client accepted from a document may call from:
   * its client_id's, and those its document sends people to (#3716). Asked
   * by `common/cors.js`.
   *
   * @param clientId - the client_id
   * @returns the origins, none for a client_id the realm does not accept
   */
  originsOf(clientId: string): string[] {
    const { log, rows, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.originsOf().");
    const out: string[] = [];
    const state = ClientIdUrl.looksLike(clientId) &&
      ClientIdUrl.accepts(clientId)
      ? applications().clientDocumentStateOf(clientId) : 'other';
    if (state === 'none' || state === 'document') {
      const row = state === 'document' ? rows.get(clientId) || {} : {};
      [clientId].concat(row.refusedAt || row.ended
        ? [] : ClientIdMetadata.listed(row.redirects))
        .forEach(function (one: string): void {
          try {
            const url = new URL(one);
            if (/^https?:$/.test(url.protocol) &&
                out.indexOf(url.origin) < 0) {
              out.push(url.origin);
            }
          } catch (e) {
            log.debug("Caught in ClientIdMetadata.originsOf(): " +
                      ((e && e.message) || e));
          }
        });
    }
    log.debug("Leaving ClientIdMetadata.originsOf(). " + out.length);
    return out;
  }

  /**
   * How a client registered from a document is shown to a person (sections
   * 10.6, 10.8 to 10.10 and 10.13).
   *
   * @param clientId - the client_id
   * @returns `{ host, reviewed, development, logo, loopbackOnly }`; the logo
   *   is an address on this origin, or ''
   */
  displayOf(clientId: string): Json {
    const { log, rows, config } = this.deps;
    log.debug("Entering ClientIdMetadata.displayOf().");
    const development = !!ClientIdService.at(clientId);
    const reviewed = !development && ClientIdUrl.reviewed(clientId);
    const row = rows.get(clientId) || {};
    const logo = reviewed && row.logo &&
      config.value('oauth2.clientIdMetadataLogos') === true
      ? realms.currentPrefix() + LOGO_PATH + row.logo : '';
    log.debug("Leaving ClientIdMetadata.displayOf().");
    return { host: new URL(clientId).host, reviewed: reviewed,
             development: development, logo: logo,
             loopbackOnly: ClientIdMetadata.loopbackOnly(row.redirects) };
  }

  /**
   * What the console shows of a client's document.
   *
   * @param clientId - the client_id
   * @returns its state, or null for a client registered in another way
   */
  describe(clientId: string): Json {
    const { log, rows, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.describe().");
    if (!ClientIdUrl.looksLike(clientId) ||
        applications().clientDocumentStateOf(clientId) !== 'document') {
      log.debug("Leaving ClientIdMetadata.describe(). Not one.");
      return null;
    }
    const row = rows.get(clientId) || {};
    const stamp = function (value: Json): string {
      return Number(value) > 0 ? new Date(Number(value)).toISOString() : '';
    };
    log.debug("Leaving ClientIdMetadata.describe().");
    return { url: clientId, host: new URL(clientId).host,
             accepted: ClientIdUrl.accepts(clientId),
             reviewed: ClientIdUrl.reviewed(clientId),
             development: !!ClientIdService.at(clientId),
             fetchedAt: stamp(row.fetchedAt), freshUntil: stamp(row.until),
             changedAt: stamp(row.changedAt),
             refusedAt: stamp(row.refusedAt) };
  }

  // -------------------------------------------------------------------------
  // AN ADMINISTRATOR'S ACTS. Each answers `{ ok, … }` or `{ ok: false,
  // errors }` with its code marked, the shape of `admin_actions.ts`.
  // -------------------------------------------------------------------------
  private act(code: string, sentence: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ClientIdMetadata.act(). " + code);
    log.debug("Leaving ClientIdMetadata.act().");
    return errorCodes.mark({ ok: false, errors: [sentence] }, code);
  }

  /**
   * Has a client's document fetched again at its next request.
   *
   * @param clientId - the client_id
   * @returns a promise of the act's answer
   */
  async expire(clientId: string): Promise<Json> {
    const { log, rows, lock } = this.deps;
    log.debug("Entering ClientIdMetadata.expire().");
    const name = stsCrypto.sha256Hex(Buffer.from(clientId, 'utf8'));
    const got: Json = await lock.withLock(name, function (): Json {
      const row = ClientIdUrl.looksLike(clientId) ? rows.get(clientId) : null;
      if (row) {
        rows.set(clientId, Object.assign({}, row, { until: 0 }));
      }
      return { ok: true, found: !!row };
    }, LOCK_SCOPE);
    if (got.locked) {
      log.debug("Leaving ClientIdMetadata.expire(). Busy.");
      return this.act('STS-OAUTH-1114', 'The document is being fetched ' +
                      'right now. Try again.');
    }
    log.debug("Leaving ClientIdMetadata.expire(). " + got.found);
    return got.found
      ? { ok: true, message: 'The document will be fetched again at the ' +
                             'client\'s next request.' }
      : this.act('STS-OAUTH-1120', 'This application was not registered ' +
                 'from a Client ID Metadata Document.');
  }

  /**
   * Runs an administrator's act on client_ids that may be a document's URL
   * while none of them is being registered from its document (#3516).
   *
   * @param urls - the client_ids
   * @param act - the act; it decides again on what is stored now
   * @returns a promise of the act's answer
   */
  async alone(urls: string[], act: () => Json): Promise<Json> {
    const { log, lock } = this.deps;
    log.debug("Entering ClientIdMetadata.alone(). " + urls.length);
    // In one order, so two acts never wait for each other's.
    const names = Array.from(new Set(urls)).sort();
    if (!names.length) {
      log.debug("Leaving ClientIdMetadata.alone(). Running the act.");
      return act();
    }
    const self = this;
    const got: Json = await lock.withLock(
      stsCrypto.sha256Hex(Buffer.from(names[0], 'utf8')),
      function (held: Json): Json {
        // Decided on what this process last heard, it could be wrong.
        return held.caughtUp ? self.alone(names.slice(1), act)
          : { ok: false, locked: 'store' };
      }, LOCK_SCOPE);
    log.debug("Leaving ClientIdMetadata.alone().");
    return got && got.locked
      ? this.act('STS-OAUTH-1114', 'The document of this client_id is being ' +
                 'read right now. Try again.')
      : got;
  }

  /**
   * Registers a client from its document as an ordinary, pre-registered
   * application (section 9.2). It is fetched now and never again.
   *
   * @param req - the request the act arrived on
   * @param clientId - the client_id
   * @param actor - who asked
   * @returns a promise of the act's answer
   */
  async preRegister(req: Req, clientId: string, actor: string):
      Promise<Json> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering ClientIdMetadata.preRegister().");
    log.debug("Leaving ClientIdMetadata.preRegister(). Alone.");
    return this.alone([clientId], function (): Promise<Json> {
      return self.preRegisterAlone(req, clientId, actor);
    });
  }

  private async preRegisterAlone(req: Req, clientId: string, actor: string):
      Promise<Json> {
    const { log, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.preRegisterAlone().");
    const problem = ClientIdUrl.problem(clientId);
    if (!ClientIdUrl.enabled() || problem) {
      log.debug("Leaving ClientIdMetadata.preRegisterAlone(). Refused.");
      return this.act('STS-OAUTH-1100', problem
        ? 'This is not a valid Client Identifier URL: ' + problem + '.'
        : 'Client ID Metadata Documents are off in this realm ' +
          '(oauth2.clientIdMetadataDocuments).');
    }
    if (applications().clientDocumentStateOf(clientId) !== 'none') {
      log.debug("Leaving ClientIdMetadata.preRegisterAlone(). Already here.");
      return this.act('STS-OAUTH-1121', 'An application with this ' +
                      'client_id is already registered.');
    }
    const read = await this.read(req, clientId);
    if (!read.ok) {
      log.debug("Leaving ClientIdMetadata.preRegisterAlone(). " + read.code);
      return this.act(String(read.code), String(read.description));
    }
    // Its name, as `apply()` claims it (#3618).
    const name = await this.deps.claimName(clientId);
    if (!name.ok) {
      log.debug("Leaving ClientIdMetadata.preRegisterAlone(). Its name is " +
                "claimed: " + name.reason);
      return this.act('STS-OAUTH-1114', 'This client_id is being given to ' +
                      'an application right now. Try again.');
    }
    let stored: Json = null;
    try {
      // Asked again after the fetch: the client may have been registered
      // meanwhile, and this act must not replace that.
      if (await this.behind(clientId)) {
        log.debug("Leaving ClientIdMetadata.preRegisterAlone(). Behind.");
        return this.act('STS-OAUTH-1114', 'Whether this client_id is ' +
                        'registered already could not be read. Try again.');
      }
      stored = applications().clientDocumentStateOf(clientId) === 'none' &&
        applications().register(clientId, read.record, {
          document: true, preRegistered: true, actor: actor,
          softwareStatement: read.statement });
    } finally {
      name.settle(!!stored);
    }
    log.debug("Leaving ClientIdMetadata.preRegisterAlone(). " + !!stored);
    return stored
      ? { ok: true, identifier: clientId, message: 'The application is ' +
          'registered from its document. The document is not fetched again.' }
      : this.act('STS-OAUTH-1121', 'The application could not be ' +
                 'registered.');
  }

  /**
   * Publishes a document for a client under development (section 10.13).
   *
   * @param req - the request the act arrived on
   * @param document - the document, without a client_id
   * @param actor - who asked
   * @returns the act's answer, with the client_id
   */
  publish(req: Req, document: Json, actor: string): Json {
    const { log, validation, applications } = this.deps;
    log.debug("Entering ClientIdMetadata.publish().");
    const base = helpers.baseUrlOf(req, 'oauth-oidc');
    let given = document;
    if (typeof given === 'string') {
      try {
        given = JSON.parse(given);
      } catch (e) {
        log.debug("Caught in ClientIdMetadata.publish(): " +
                  ((e && e.message) || e));
        given = null;
      }
    }
    if (!ClientIdService.enabled() || !/^https:/.test(base)) {
      log.debug("Leaving ClientIdMetadata.publish(). Off.");
      return this.act('STS-OAUTH-1122', 'This realm publishes no Client ID ' +
                      'Metadata Documents (oauth2.clientIdMetadataService), ' +
                      'or is not reached over https.');
    }
    if (!given || typeof given !== 'object' || Array.isArray(given)) {
      log.debug("Leaving ClientIdMetadata.publish(). Not an object.");
      return this.act('STS-OAUTH-1122', 'The document is not a JSON object.');
    }
    const shape = validation().checkDocument(given, 'document');
    const problem = ClientIdDocument.secretProblem(given) ||
      applications().registrationUriProblem(given);
    if (!shape.ok || problem || given.client_id !== undefined) {
      log.debug("Leaving ClientIdMetadata.publish(). Refused.");
      return this.act('STS-OAUTH-1122', 'The document cannot be published: ' +
        (!shape.ok ? shape.detail
          : problem ? String(problem.why || problem.description)
          : 'leave client_id out, this service chooses it'));
    }
    const row = ClientIdService.publish(base, given, actor);
    if (row) {
      this.audited(row.url, actor, 'A development client\'s metadata ' +
                   'document was published');
    }
    log.debug("Leaving ClientIdMetadata.publish(). " + !!row);
    return row
      ? { ok: true, clientId: row.url,
          expiresAt: new Date(row.expiresAt).toISOString(),
          message: 'The document is published. Its client_id is ' + row.url +
                   '.' }
      : this.act('STS-OAUTH-1122', 'This realm publishes no more documents.');
  }

  /**
   * Takes a published document away. Its client is refused from then on.
   *
   * @param clientId - its client_id
   * @param actor - who asked
   * @returns the act's answer
   */
  unpublish(clientId: string, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.unpublish().");
    const gone = ClientIdService.remove(clientId);
    if (gone) {
      this.audited(clientId, actor, 'A development client\'s metadata ' +
                   'document was withdrawn');
    }
    log.debug("Leaving ClientIdMetadata.unpublish(). " + gone);
    return gone ? { ok: true, message: 'The document is no longer published.' }
      : this.act('STS-OAUTH-1120', 'This realm publishes no document at ' +
                 'that client_id.');
  }

  /**
   * What the console's create page shows: whether the realm takes and
   * publishes documents, and the ones it publishes.
   *
   * @returns `{ accepts, publishes, published }`
   */
  publishedView(): Json {
    const { log } = this.deps;
    log.debug("Entering ClientIdMetadata.publishedView().");
    log.debug("Leaving ClientIdMetadata.publishedView().");
    return { accepts: ClientIdUrl.enabled(),
             publishes: ClientIdService.enabled(),
             published: ClientIdService.list().map(function (row: Json) {
               return { clientId: row.url,
                        name: String(row.document.client_name || ''),
                        createdBy: row.createdBy,
                        createdAt: new Date(row.createdAt).toISOString(),
                        expiresAt: new Date(row.expiresAt).toISOString() };
             }) };
  }

  private audited(clientId: string, actor: string, summary: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering ClientIdMetadata.audited().");
    audit().audit({ action: 'application.update', actor: actor,
                    protocol: 'OAuth 2.0', channel: 'internal',
                    target: clientId, summary: summary + '.' });
    log.debug("Leaving ClientIdMetadata.audited().");
  }

  // -------------------------------------------------------------------------
  // HOUSEKEEPING, a job of the scheduler (root CLAUDE.md, *Anything periodic
  // is a scheduler job*). Correctness is `fresh()`'s and `accepts()`'s.
  // -------------------------------------------------------------------------
  /**
   * Removes the clients whose document was not fetched for 90 days, or 30 for
   * one nobody listed, the rows and logos nothing uses, and the published
   * documents that ended. A client an agent's credential names is kept.
   *
   * @returns a promise of `{ removed, published }`
   */
  async cleanUp(): Promise<Json> {
    const { log, rows, logos, now, applications, agents } = this.deps;
    log.debug("Entering ClientIdMetadata.cleanUp().");
    await this.endDelisted();
    const cutoff = now() - OauthOidcProperties.CLIENT_DOCUMENT_IDLE_MS;
    const unlistedCutoff = now() -
      OauthOidcProperties.CLIENT_DOCUMENT_UNLISTED_IDLE_MS;
    const idle: string[] = [];
    const used = new Set<string>();
    rows.forEach(function (row: Json, url: string): void {
      if (Number(row.fetchedAt) < (row.unlisted ? unlistedCutoff : cutoff)) {
        idle.push(url);
      } else if (row.logo) {
        used.add(String(row.logo));
      }
    });
    let removed = 0;
    await loopSlices.eachInSlices(idle, function (url: string): void {
      const state = applications().clientDocumentStateOf(url);
      if (state === 'document') {
        if (agents().recordsClient(url)) {
          return;
        }
        const gone = applications().deleteApplication(url,
          { actor: 'client-id-metadata' });
        if (!gone || !gone.ok) {
          return;
        }
      }
      rows.delete(url);
      removed += 1;
    }, OauthOidcProperties.CLIENT_DOCUMENT_REMOVE_SLICE);
    const stale: string[] = [];
    logos.forEach(function (logo: Json, id: string): void {
      if (!used.has(id) &&
          Number(logo.at) < now() - OauthOidcProperties.DAY_MS) {
        stale.push(id);
      }
    });
    stale.forEach(function (id: string): void {
      logos.delete(id);
    });
    const ended = ClientIdService.removeEnded();
    log.debug("Leaving ClientIdMetadata.cleanUp(). " + removed);
    return { removed: removed, published: ended };
  }

  /**
   * Ends what every client was issued whose client_id the ambient realm does
   * not accept any more, so accepting it again brings nothing back. Such a
   * token is refused already (`applications.tokensEnded()`). Run when a
   * setting changes, by whichever processes hear of it, and by the clean-up
   * job for a change made while the service was down.
   *
   * @returns a promise of how many clients it ended
   */
  async endDelisted(): Promise<number> {
    const { log, rows, applications, revocation } = this.deps;
    log.debug("Entering ClientIdMetadata.endDelisted().");
    const gone: string[] = [];
    rows.forEach(function (row: Json, url: string): void {
      if (!row.ended && !ClientIdUrl.accepts(url)) {
        gone.push(url);
      }
    });
    let count = 0;
    await loopSlices.eachInSlices(gone, function (url: string): void {
      const row = rows.get(url);
      if (row && !row.ended && !ClientIdUrl.accepts(url) &&
          applications().clientDocumentStateOf(url) === 'document' &&
          revocation().clientDocumentChanged(url,
            'the realm no longer accepts its client_id')) {
        rows.set(url, Object.assign({}, row, { until: 0, ended: true }));
        count += 1;
      }
    }, OauthOidcProperties.CLIENT_DOCUMENT_REMOVE_SLICE);
    log.debug("Leaving ClientIdMetadata.endDelisted(). " + count);
    return count;
  }

  /**
   * Has `endDelisted()` run in each realm a change of the settings reaches.
   */
  watchSettings(): void {
    const { log, config, realms, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering ClientIdMetadata.watchSettings().");
    // Outside the write that changed the setting, and after it.
    const later = function (ids: () => string[]): void {
      log.debug("Entering later().");
      writeScope.independent(function (): void {
        setImmediate(function (): void {
          ids().forEach(function (id: string): void {
            realms.run(id, function (): void {
              self.endDelisted().catch(function (e: Json): void {
                log.error(errorCodes.tag('STS-OAUTH-1117') + 'oauth2: the ' +
                          'tokens of the clients this realm no longer ' +
                          'accepts could not be ended; the clean-up job ' +
                          'tries again: ' + ((e && e.message) || e));
              });
            });
          });
        });
      });
      log.debug("Leaving later().");
    };
    config.onOverridesChanged(function (keys: string[]): void {
      if (ClientIdUrl.decidedBy(keys)) {
        later(function (): string[] {
          return realms.list().map(function (one: Json): string {
            return one.id;
          });
        });
      }
    });
    realms.onChange(function (id: string, what: string): void {
      if (what === 'set-override' || what === 'clear-override' ||
          what === 'update') {
        later(function (): string[] {
          return [id];
        });
      }
    });
    log.debug("Leaving ClientIdMetadata.watchSettings().");
  }

  /**
   * Registers the clean-up job, a cluster job per realm.
   */
  scheduleJobs(): void {
    const { log, scheduler } = this.deps;
    const self = this;
    log.debug("Entering ClientIdMetadata.scheduleJobs().");
    const s = scheduler();
    if (s.job(CLEANUP_JOB)) {
      log.debug("Leaving ClientIdMetadata.scheduleJobs(). Registered.");
      return;
    }
    s.register({
      id: CLEANUP_JOB,
      title: 'Clients from Client ID Metadata Documents that are not used',
      describe: 'Removes each client registered from its Client ID ' +
                'Metadata Document whose document was not fetched for 90 ' +
                'days, or 30 for one no administrator listed, unless an ' +
                'agent\'s credential names it, the logos no client ' +
                'uses, and the development documents that ended.',
      owner: 'oauth-oidc/client_id_metadata.ts',
      kind: 'cluster', scope: 'realm', everyMs: function (): number {
        return OauthOidcProperties.CLIENT_DOCUMENT_CLEANUP_MS;
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.cleanUp();
      }
    });
    log.debug("Leaving ClientIdMetadata.scheduleJobs(). On the scheduler.");
  }

  /**
   * Registers the two public documents: one this realm publishes for a
   * client under development, and a copied logo.
   *
   * @param app - the express app
   */
  registerRoutes(app: Json): void {
    const { log, errorCodes, logos } = this.deps;
    log.debug("Entering ClientIdMetadata.registerRoutes().");
    app.get(ClientIdService.PATH + ':id', function (req: Req, res: Res) {
      log.debug("Entering GET " + ClientIdService.PATH + ":id.");
      const row = ClientIdService.get(String(req.params.id));
      if (!row) {
        errorCodes.mark(res, 'STS-OAUTH-1123');
        res.status(HttpStatus.NOT_FOUND).set('Cache-Control', 'no-store')
          .json({ error: 'not_found' });
        log.debug("Leaving GET " + ClientIdService.PATH + ":id. None.");
        return;
      }
      // It may carry a key, and it must stop answering when it is taken
      // away.
      res.set('Cache-Control', 'no-store');
      res.status(HttpStatus.OK).json(row.document);
      log.debug("Leaving GET " + ClientIdService.PATH + ":id.");
    });
    app.get(LOGO_PATH + ':id', function (req: Req, res: Res) {
      log.debug("Entering GET " + LOGO_PATH + ":id.");
      const logo = /^[0-9a-f]{64}$/.test(String(req.params.id))
        ? logos.get(String(req.params.id)) : null;
      if (!logo) {
        errorCodes.mark(res, 'STS-OAUTH-1123');
        res.status(HttpStatus.NOT_FOUND).set('Cache-Control', 'no-store')
          .type('text/plain').send('Not found\n');
        log.debug("Leaving GET " + LOGO_PATH + ":id. None.");
        return;
      }
      res.set('X-Content-Type-Options', 'nosniff')
        .set('Content-Security-Policy',
             require('../common/app').contentSecurityPolicy(LOGO_POLICY))
        // Its name is its digest, so what it names never changes.
        .set('Cache-Control', 'public, max-age=86400, immutable')
        .status(HttpStatus.OK).type(String(logo.type))
        .send(Buffer.from(String(logo.data), 'base64'));
      log.debug("Leaving GET " + LOGO_PATH + ":id.");
    });
    log.debug("Leaving ClientIdMetadata.registerRoutes().");
  }
}

const slot = new InstanceSlot<ClientIdMetadata>(
  'oauth-oidc/client_id_metadata',
  () => new ClientIdMetadata(ClientIdMetadata.defaultDeps()),
  function (instance: ClientIdMetadata): void {
    instance.scheduleJobs();
    instance.watchSettings();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Clients registered from their own Client ID Metadata Document.
 * @namespace
 */
export = {
  ClientIdMetadata: ClientIdMetadata,
  /**
   * Installs the instance the composition root built and runs its wire step.
   */
  installInstance: (instance: ClientIdMetadata): void =>
    slot.install(instance),
  /**
   * Says where the instance in use came from.
   */
  instanceOrigin: (): string => slot.origin(),
  CLEANUP_JOB: CLEANUP_JOB,
  LOGO_PATH: LOGO_PATH,
  registerRoutes: slot.forward('registerRoutes'),
  enabled: slot.forward('enabled'),
  admit: slot.forward('admit'),
  ensure: slot.forward('ensure'),
  consentAfter: slot.forward('consentAfter'),
  displayOf: slot.forward('displayOf'),
  originsOf: slot.forward('originsOf'),
  describe: slot.forward('describe'),
  expire: slot.forward('expire'),
  preRegister: slot.forward('preRegister'),
  alone: slot.forward('alone'),
  endDelisted: slot.forward('endDelisted'),
  publish: slot.forward('publish'),
  unpublish: slot.forward('unpublish'),
  publishedView: slot.forward('publishedView'),
  cleanUp: slot.forward('cleanUp')
};
