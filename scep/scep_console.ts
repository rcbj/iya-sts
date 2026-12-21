// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scep_console.ts
//
// ---------------------------------------------------------------------------
// WHAT THE TWO SCEP CONSOLE PAGES AND THEIR MANAGEMENT API OPERATIONS READ AND
// DO — ONE MODEL, TWO DOORS (rule 7).
//
//   GET  /admin/scep           scepView()         Protocols -> SCEP
//   GET  /admin/scep/monitor   scepMonitorView()  Monitoring -> SCEP
//                                                 enrollments
//   POST /admin/scep           scepAction()       create-challenge,
//                                                 delete-challenge, reissue-ra,
//                                                 revoke-certificate,
//                                                 add-host-name,
//                                                 remove-host-name
//
// `gnap/gnap_console.ts`'s arrangement exactly, and `tests/admin_actions_
// layer.js`'s properties hold for it: **no route, no `res`, no markup**, a
// view reads nothing from the request but its query and its base URL, and an
// action is a function of (body, context). `scep_admin.ts` draws the markup and
// `scep_api.ts` sends the JSON, both out of the SAME call.
//
// **THE ACTIONS VALIDATE THEIR OWN BODIES**, here rather than at either door,
// because there are two doors and a schema at each would be two schemas: the
// console's form and a JSON body copied from `/admin-api`'s document reach the
// same `checkParsed()` against the same zod object. The OpenAPI document's ajv
// `requestBody` schema is the THIRD statement of the shape, for a caller
// reading the document, and `tests/scep_enrollment.js` compares the two.
//
// **NO PRIVATE KEY IS IN ANY VIEW.** The RA row carries its certificate and
// nothing else (`scep_ra.describe()`), a challenge row carries its id and never
// its secret, and the one action that reveals a secret — create-challenge —
// answers it once and writes nothing that could repeat it.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `ScepConsole` takes the modules it uses through its constructor
// (`ScepConsoleDeps`). Since #50's R2 the composition root builds the instance
// (`ScepConsole.defaultDeps()`) and installs it; the module's old export names
// are FACADES that forward to it, for the JavaScript callers, and a process
// without the root builds a default when the module finishes loading.
// `ScepConsole` is exported beside them for the composition root.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
const { log, baseUrlOf } = helpers;
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import mode = require('../common/mode');
import realms = require('../common/realms');
import validation = require('../common/validation');
import core = require('../common/cert_enrollment');
import monitor = require('../common/enrollment_monitor');
import adminViews = require('../admin-core/admin_views');
import cms = require('./scep_cms');
import ra = require('./scep_ra');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');

/**
 * The six things an operator does by hand on the SCEP page: create or delete a
 * challenge, reissue the RA certificate, revoke a certificate, add or remove a
 * host name.
 */
const SCEP_ACTIONS = ['create-challenge', 'delete-challenge', 'reissue-ra',
                      'revoke-certificate', 'add-host-name',
                      'remove-host-name'];

// EACH ACTION'S BODY AND EACH VIEW'S QUERY ARE THEIR OPERATIONS' IN THE
// MANAGEMENT API OPENAPI DOCUMENT (#1579): `models/api/management.tsp`, which
// `/admin-api` already holds an action's body to. The validators are built
// from it by `common/model_zod.ts`, so an in-process caller meets the same
// check and the document is the one source; a parameter declaring
// `allowEmptyValue` takes an empty value as none, as a form's control sends.
const OPERATIONS: Record<string, string> = {
  'create-challenge': 'createScepChallenge',
  'delete-challenge': 'deleteScepChallenge',
  'reissue-ra': 'reissueScepRa',
  'revoke-certificate': 'revokeScepCertificate',
  'add-host-name': 'addScepHostName',
  'remove-host-name': 'removeScepHostName'
};

/**
 * The body schema of each SCEP action.
 */
const ACTION_SCHEMAS: Record<string, any> = {};
Object.keys(OPERATIONS).forEach(function (action) {
  ACTION_SCHEMAS[action] = ModelZod.body('management', OPERATIONS[action]);
});

// The revocation reasons an operator may give an enrolled certificate: RFC
// 5280's list without the CA and attribute-authority ones, which describe an
// authority rather than a leaf, and without certificateHold, which the core's
// record has no way to lift again — the revoke operation's own list in the
// model.
/**
 * The RFC 5280 revocation reasons an operator may give an enrolled certificate.
 */
const REVOKE_REASONS: string[] = ModelZod.operation('management',
  'revokeScepCertificate').requestBody.content['application/json'].schema
  .properties.reason.enum.slice(0);

// The query each view accepts, by the view's operation. Unknown parameters
// are stripped; a repeated one is refused by `validation.check()`.
const VIEW_QUERIES: Record<string, any> = {
  view: ModelZod.query('management', 'getScep'),
  monitor: ModelZod.query('management', 'getScepMonitor')
};

// What SCEP does not do, drawn on the page and in the JSON. scep/CLAUDE.md
// carries the argument for each.
/**
 * What SCEP here does not do, each with its reason, drawn on the page and in
 * the JSON.
 */
const EXCEPTIONS = [
  { what: 'An ECDSA, EdDSA or post-quantum requester key',
    why: 'A CertRep is encrypted to the requester with RSA key transport ' +
         '(RFC 8894 section 3.2.2), so a request or a signer that is not RSA ' +
         'is refused badAlg. Every one of the nine profiles is issued over ' +
         'SCEP for an RSA key; use ACME or EST for any other key.' },
  { what: 'PENDING (manual approval)',
    why: 'Nothing in this service approves a request by hand. A request is ' +
         'issued or refused in the exchange that makes it, and CertPoll ' +
         'answers what a completed transaction produced.' },
  { what: 'GetNextCACert',
    why: 'There is no pre-announced CA rollover to hand out: a rebuilt ' +
         'hierarchy is published at once. It answers HTTP 501 and is not in ' +
         'GetCACaps.' },
  { what: 'SHA-1 and MD5 signatures, DES and DES-EDE3 content encryption',
    why: 'Refused badAlg. SHA-256/384/512 and AES-128/192/256-CBC are ' +
         'accepted; configure a client with `-S sha256 -E aes`.' },
  { what: 'The requester\'s keyUsage, extendedKeyUsage and basicConstraints',
    why: 'Taken from the profile the challenge names, never from the request ' +
         '— as for every enrollment protocol here.' },
  { what: 'A profile other than the challenge\'s',
    why: 'The challenge names ONE profile; a URL naming another is refused, ' +
         'and a renewal keeps the profile of the certificate it renews.' }
];

// What `ScepConsole` needs from the rest of the service: the modules this file
// used to reach for itself, passed in so that the composition root can build
// one and a test can build one with stubs.
interface ScepConsoleDeps {
  log: typeof log;
  baseUrlOf: typeof baseUrlOf;
  config: typeof config;
  errorCodes: typeof errorCodes;
  mode: typeof mode;
  realms: typeof realms;
  validation: typeof validation;
  core: typeof core;
  monitor: typeof monitor;
  adminViews: typeof adminViews;
  cms: typeof cms;
  ra: typeof ra;
  // Required when first called, as the JavaScript did, for the reason
  // given where each is called.
  loadScep(): typeof import('./scep');
  // The plain-HTTP base SCEP is also answered on (#210): the address the
  // revocation listener publishes, with the ambient realm's prefix.
  plainBase(): string;
}

/**
 * What the two SCEP console pages and their management API operations read and
 * do: one model, two doors (rule 7).
 *
 * No route, no response and no markup: a view reads only the request's query
 * and base URL, and an action is a function of its body and context.
 */
class ScepConsole {
  /**
   * Builds the view model.
   *
   * @param deps - the modules it reads
   */
  constructor(private readonly deps: ScepConsoleDeps) {
    deps.log.debug("Entering ScepConsole.constructor().");
    deps.log.debug("Leaving ScepConsole.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the modules the load-time instance is built from
   */
  static defaultDeps(): ScepConsoleDeps {
    helpers.log.debug("Entering ScepConsole.defaultDeps().");
    helpers.log.debug("Leaving ScepConsole.defaultDeps().");
    return {
      log: log,
      baseUrlOf: baseUrlOf,
      config: config,
      errorCodes: errorCodes,
      mode: mode,
      realms: realms,
      validation: validation,
      core: core,
      monitor: monitor,
      adminViews: adminViews,
      cms: cms,
      ra: ra,
      loadScep: function () {
        return require('./scep');
      },
      // LAZILY, like `loadScep`: `pki_revocation.js` is a library, but it
      // reaches the PKI store, and nothing about drawing a console page
      // should load that before the page is asked for.
      plainBase: function () {
        return require('../common/pki_revocation').httpBaseInRealm();
      }
    };
  }

  /**
   * Builds a refusal marked with an error code.
   *
   * @param code - the STS error code
   * @param errors - the sentences
   * @returns `ok: false` and the errors
   */
  refused(code, errors) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ScepConsole.refused(). code=" + code);
    log.debug("Leaving ScepConsole.refused().");
    return errorCodes.mark({ ok: false, errors: errors }, code);
  }

  /**
   * Returns the SCEP settings group.
   *
   * @returns the settings
   */
  settingsJson(): any {
    const { log, adminViews } = this.deps;
    log.debug("Entering ScepConsole.settingsJson().");
    log.debug("Leaving ScepConsole.settingsJson().");
    // THE PAGE'S SETTINGS BLOCK (#446), as every page that owns settings
    // answers it — the page is drawn from this view alone. It was the SCEP
    // group's bare rows until then.
    return adminViews.settingsBlockOf('/admin/cert-issuance', ['SCEP']);
  }

  /**
   * Validates the query string of one of the two views against its
   * operation's.
   *
   * @param req - the request
   * @param view - `view` (GET /admin-api/scep) or `monitor`
   * @returns the validation's answer
   */
  queryOf(req, view?) {
    const { log, validation } = this.deps;
    log.debug("Entering ScepConsole.queryOf().");
    const checked = validation.check(req, 'query',
                                     VIEW_QUERIES[view || 'view']);
    log.debug("Leaving ScepConsole.queryOf(). ok=" + checked.ok);
    return checked;
  }

  // Who a console session is, for `createdBy` and `by`. The management API has
  // no session and passes its own actor.
  /**
   * Returns the username of the console session making a request.
   *
   * @param req - the request
   * @returns the username, or ''
   */
  actorOf(req) {
    const { log, adminViews } = this.deps;
    log.debug("Entering ScepConsole.actorOf().");
    let state = null;
    try {
      state = adminViews.gateStateFor(req);
    } catch (e) {
      log.debug("Caught in ScepConsole.actorOf(): " + ((e && e.message) || e));
      state = null;
    }
    log.debug("Leaving ScepConsole.actorOf().");
    return (state && state.username) || '';
  }

  // The SCEP URL for a profile on the plain-HTTP listener, which is where a
  // client with no TLS — sscep, most device firmware — reaches it (#210).
  /**
   * Returns the SCEP URL for a profile on the plain-HTTP listener, where a
   * client with no TLS reaches it.
   *
   * @param profile - the profile; the bare endpoint when omitted
   * @returns the URL
   */
  plainUrlOf(profile) {
    const { log, plainBase } = this.deps;
    log.debug("Entering ScepConsole.plainUrlOf().");
    log.debug("Leaving ScepConsole.plainUrlOf().");
    return plainBase() + '/enroll/scep' + (profile ? '/' + profile : '');
  }

  /**
   * Returns the realm's SCEP endpoint URLs.
   *
   * @param req - the request, for its base URL
   * @returns the SCEP, CGI, GetCACaps, GetCACert and PKIOperation URLs
   */
  endpointsOf(req) {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering ScepConsole.endpointsOf().");
    const base = baseUrlOf(req, 'scep') + '/enroll/scep';
    log.debug("Leaving ScepConsole.endpointsOf().");
    return {
      scep: base,
      cgi: base + '/pkiclient.exe',
      getCaCaps: base + '?operation=GetCACaps',
      getCaCert: base + '?operation=GetCACert',
      pkiOperation: base + '?operation=PKIOperation'
    };
  }

  /**
   * Lists every profile with whether SCEP may issue it here, what it needs and
   * its URL.
   *
   * @param req - the request, for its base URL
   * @returns the rows
   */
  profileRows(req) {
    const { log, baseUrlOf, core } = this.deps;
    log.debug("Entering ScepConsole.profileRows().");
    const base = baseUrlOf(req, 'scep') + '/enroll/scep/';
    const allowed = core.allowedProfiles('scep');
    log.debug("Leaving ScepConsole.profileRows().");
    // The device profile (#164 phase 2) beside /admin/pki's nine.
    return core.PROFILE_IDS.concat([core.DEVICE_PROFILE]).map(function (id) {
      return { id: id, allowed: allowed.indexOf(id) >= 0,
               needs: id === core.DEVICE_PROFILE
                 ? 'a device entry — the one the request\'s urn:sts:device: ' +
                   'names, or a new one; a TPM key attestation in product'
                 : core.PROFILE_NEEDS[id] || '',
               keys: 'RSA only over SCEP',
               url: base + id };
    });
  }

  /**
   * Returns an enrolled certificate as the page and the API list it.
   *
   * @param one - the enrolled record
   * @returns the row
   */
  certificateRow(one) {
    const { log } = this.deps;
    log.debug("Entering ScepConsole.certificateRow().");
    log.debug("Leaving ScepConsole.certificateRow().");
    return {
      serialHex: one.serialHex, entry: one.entry, entryUri: one.entryUri,
      profile: one.profile, subject: one.subject, names: one.names || [],
      keyAlg: one.keyAlg || '', status: one.status, notBefore: one.notBefore,
      notAfter: one.notAfter, issuedAt: one.issuedAt,
      requestedBy: one.requestedBy || null, replaces: one.replaces || null,
      revoked: one.revoked || null, thumbprint: one.thumbprint || ''
    };
  }

  /**
   * Returns the mode and what it requires of certificate enrollment, with
   * SCEP's note on plain HTTP.
   *
   * @returns the note
   */
  modeNote() {
    const { log, mode } = this.deps;
    log.debug("Entering ScepConsole.modeNote().");
    const row = (mode.REQUIREMENTS || []).filter(function (one) {
      return one.id === 'certificate-enrollment';
    })[0] || null;
    log.debug("Leaving ScepConsole.modeNote().");
    return {
      mode: mode.current(),
      requirement: row,
      scep: 'SCEP is not refused over plain HTTP in either mode: its ' +
            'messages are signed and encrypted CMS (RFC 8894 section 2.1). ' +
            'The challenge password and the request signature are verified ' +
            'in both modes.'
    };
  }

  // ---------------------------------------------------------------------------
  // GET /admin/scep
  // ---------------------------------------------------------------------------
  /**
   * Builds everything `/admin/scep` draws and `GET /admin-api/scep` answers:
   * endpoints, Issuing CA, RA certificate, profiles, challenges, host names,
   * certificates and settings.
   *
   * @param req - the request
   * @returns the view
   */
  scepView(req) {
    const { log, core, adminViews, baseUrlOf, realms, config, loadScep, cms,
            ra } = this.deps;
    log.debug("Entering ScepConsole.scepView().");
    const query = (req && req.query) || {};
    const chain = core.caChainOf('scep');
    const authority = core.authorityOf('scep');
    const challenges = core.challengesInRealm();
    const credentialPaging = adminViews.pagingOf(query, challenges.length,
      { name: 'credentials', noun: 'challenge passwords' });
    const certificates = core.certificatesInRealm('scep');
    const certificatePaging = adminViews.pagingOf(query, certificates.length,
      { name: 'certificates', noun: 'certificates' });
    const scepBase = baseUrlOf(req, 'scep') + '/enroll/scep';
    const json = {
      page: '/admin/scep',
      title: 'SCEP',
      realm: realms.currentId(),
      enabled: config.value('scep.enabled') !== false,
      specifications: ['RFC 8894', 'RFC 5652', 'RFC 2986', 'RFC 5280'],
      endpoints: this.endpointsOf(req),
      capabilities: loadScep().CAPABILITIES.slice(),
      operations: loadScep().OPERATIONS.slice(),
      messageTypes: cms.MESSAGE_TYPES,
      algorithms: cms.algorithms(),
      authority: authority ? {
        subject: authority.subject, serialHex: authority.serialHex,
        keyAlg: authority.keyAlg, signatureAlg: authority.signatureAlg,
        notBefore: authority.notBefore, notAfter: authority.notAfter,
        thumbprint: authority.thumbprint,
        certificatePem: authority.certificatePem,
        intermediate: authority.intermediate ? {
          subject: authority.intermediate.subject,
          notAfter: authority.intermediate.notAfter } : null,
        root: authority.root ? { subject: authority.root.subject,
                                 notAfter: authority.root.notAfter } : null
      } : null,
      hierarchyBuilt: !!chain.ok,
      authorityNote: chain.ok ? '' : 'This realm has no SCEP Issuing CA yet. ' +
        'Build the hierarchy on /admin/pki (or POST /admin-api/pki/build); ' +
        'GetCACert answers 503 until then.',
      ra: ra.describe(realms.currentId()),
      profiles: this.profileRows(req),
      refusedProfiles: core.REFUSED_PROFILES.slice(),
      defaultProfile: core.defaultProfile('scep'),
      challenges: {
        paging: adminViews.pagingJson(credentialPaging),
        rows: challenges.slice(credentialPaging.offset,
          credentialPaging.offset + credentialPaging.perPage)
          .map(function (one) {
            return { id: one.id, entry: one.entry, entryUri: one.entryUri,
                     profile: one.profile, status: one.status,
                     createdAt: one.createdAt, expiresAt: one.expiresAt,
                     createdBy: one.createdBy || '', usedAt: one.usedAt,
                     url: scepBase + '/' + one.profile };
          })
      },
      hostNames: core.hostNamesInRealm(),
      certificates: {
        paging: adminViews.pagingJson(certificatePaging),
        rows: certificates.slice(certificatePaging.offset,
          certificatePaging.offset + certificatePaging.perPage)
          .map(this.certificateRow.bind(this))
      },
      exceptions: EXCEPTIONS.slice(),
      mode: this.modeNote(),
      revokeReasons: REVOKE_REASONS.slice(),
      actions: SCEP_ACTIONS.slice(),
      settings: this.settingsJson()
    };
    log.debug("Leaving ScepConsole.scepView(). " + certificates.length +
              " certificate(s).");
    return json;
  }

  // ---------------------------------------------------------------------------
  // GET /admin/scep/monitor
  // ---------------------------------------------------------------------------
  /**
   * Builds everything `/admin/scep/monitor` draws and `GET
   * /admin-api/scep/monitor` answers.
   *
   * @param req - the request
   * @returns the view
   */
  scepMonitorView(req) {
    const { log, monitor, adminViews, realms, core } = this.deps;
    log.debug("Entering ScepConsole.scepMonitorView().");
    const query = (req && req.query) || {};
    const snap = monitor.snapshot('scep') || {};
    const recent = snap.recent || [];
    const paging = adminViews.pagingOf(query, recent.length,
                                       { noun: 'requests' });
    const json = {
      page: '/admin/scep/monitor',
      title: 'SCEP enrollments',
      realm: realms.currentId(),
      since: snap.startedAt,
      processes: snap.processes,
      totals: { requests: snap.requests || 0, issued: snap.issued || 0,
                refused: snap.refused || 0, revoked: snap.revoked || 0,
                challengesCreated: snap.credentialsCreated || 0 },
      operations: snap.operations || {},
      profiles: snap.profiles || {},
      principals: snap.principals || {},
      errorCodes: snap.codes || {},
      statuses: snap.statuses || {},
      failInfo: snap.failInfos || {},
      // COUNTED, not listed (#352): the tile wants a number, and the list
      // built a row per certificate to have its length read.
      issuedCertificates: core.certificateCountsInRealm('scep').held,
      lastAt: snap.lastAt || null,
      paging: adminViews.pagingJson(paging),
      recent: recent.slice(paging.offset, paging.offset + paging.perPage)
    };
    log.debug("Leaving ScepConsole.scepMonitorView().");
    return json;
  }

  // ---------------------------------------------------------------------------
  // POST /admin/scep — the six things an operator does by hand. Asynchronous,
  // because re-issuing the RA certificate generates a key and revoking signs.
  // ---------------------------------------------------------------------------
  /**
   * Turns a posted `kind` and `identifier` into an entry.
   *
   * @param value - the posted fields
   * @returns the entry's `kind` and `id`
   */
  entryOf(value) {
    const { log } = this.deps;
    log.debug("Entering ScepConsole.entryOf().");
    log.debug("Leaving ScepConsole.entryOf().");
    return { kind: value.kind, id: String(value.identifier) };
  }

  // **THE HINT NAMES THE PLAIN-HTTP URL (#210, 2026-09-24).** It named the
  // https one until then, which sscep refuses outright ("illegal URL") — it
  // has no TLS — so the one client the hint was written for could not run
  // it. `url` here is the plain listener's (`plainUrlOf()`).
  /**
   * Returns the `sscep` commands that use a created challenge password.
   *
   * @param url - the plain-HTTP SCEP URL
   * @param challenge - the challenge password
   * @param entry - the entry the challenge is for
   * @param profile - the challenge's profile, for the realm's RSA floor
   * @returns the commands
   */
  sscepHint(url, challenge, entry, profile?) {
    const { log, core } = this.deps;
    log.debug("Entering ScepConsole.sscepHint().");
    const org = core.organisationOf();
    // THE KEY THE HINT MAKES IS ONE THE REALM WILL CERTIFY (#2602). It was
    // rsa:2048, and since a request under the profile's RSA floor is
    // refused (STS-ENROLL-0099, keys.peerRsaMinBits, 3072 in product) the
    // hint run as written failed there. 3072 at least, so that it does not
    // change size when a development realm moves to product.
    const bits = Math.max(3072, Number(core.rsaFloorFor(profile).bits) || 0);
    log.debug("Leaving ScepConsole.sscepHint().");
    return [
      'sscep getca -u ' + url + ' -c ca.crt',
      // `prompt=no` (#210): without it OpenSSL reads the [a] section as
      // prompt text, writes NO challengePassword into the request, and
      // every request the hint made was refused STS-SCEP-0035. The subject
      // is the one the certificate will carry (the core's CN and O), since
      // sscep warns when the two differ.
      'openssl req -new -newkey rsa:' + bits + ' -nodes -keyout key.pem ' +
        '-out req.csr ' +
        '-addext "subjectAltName=URI:' +
        core.entryUri(entry) + '" -config <(printf "[req]\\nprompt=no\\n' +
        'distinguished_name=dn\\nattributes=a\\n[dn]\\nCN=' + entry.id +
        '\\nO=' + org.organisation +
        (org.country ? '\\nC=' + org.country : '') +
        '\\n[a]\\nchallengePassword=' + challenge + '\\n")',
      // `-c` is the certificate sscep VERIFIES THE REPLY WITH, and the RA
      // signs every CertRep: ca.crt-0 (GetCACert lists the RA first). The
      // hint said ca.crt-1, the Issuing CA, until #210, and sscep refused
      // every reply as "error verifying signature".
      'sscep enroll -u ' + url + ' -c ca.crt-0 -e ca.crt-0 -k key.pem ' +
        '-r req.csr -l cert.pem -S sha256 -E aes'
    ].join('\n');
  }

  /**
   * Performs one SCEP action from a console form or `POST
   * /admin-api/scep/:action`.
   *
   * @param body - the action and its fields
   * @param context - `actor`, `via` and `req` (the request, for its base URL)
   * @returns a promise of `ok` and what the action did, or a refusal
   */
  async scepAction(body, context) {
    const { log, validation, core, errorCodes, baseUrlOf, monitor, ra,
            realms } = this.deps;
    log.debug("Entering ScepConsole.scepAction(). action=" +
              (body && body.action));
    const ctx = context || {};
    const actor = String(ctx.actor || '');
    const action = String((body && body.action) || '');
    const schema = ACTION_SCHEMAS[action];
    if (!schema) {
      log.debug("Leaving ScepConsole.scepAction(). Unknown action.");
      return this.refused('STS-SCEP-0062',
                          ['Unknown action "' + action + '". The ' +
        SCEP_ACTIONS.length + ' are: ' + SCEP_ACTIONS.join(', ') + '.']);
    }
    // What the request carries beside the operation's body: the action (the
    // path's). Who acts is the context's, never a member (#1579).
    const fields = Object.assign({}, body || {});
    delete fields.action;
    const posted = validation.checkParsed(fields, 'body', schema);
    if (!posted.ok) {
      log.debug("Leaving ScepConsole.scepAction(). Malformed.");
      return this.refused('STS-SCEP-0061', [posted.detail]);
    }
    const value = posted.value;
    if (action === 'create-challenge') {
      const target = this.entryOf(value);
      const made = core.createScepChallenge({
        target: target, profile: value.profile || undefined,
        createdBy: actor, lifetimeS: value.lifetimeS || undefined });
      if (!made.ok) {
        log.debug("Leaving ScepConsole.scepAction(). The challenge was " +
                  "refused.");
        return this.refused(errorCodes.codeOf(made) || 'STS-SCEP-0061',
                            made.errors);
      }
      const url = baseUrlOf(ctx.req, 'scep') + '/enroll/scep/' + made.profile;
      const plainUrl = this.plainUrlOf(made.profile);
      monitor.record('scep', { operation: 'create-challenge',
                               outcome: 'credential', status: HttpStatus.OK,
                               profile: made.profile,
                               principal: actor || ctx.via || '',
                               target: core.entryUri(made.target) });
      log.debug("Leaving ScepConsole.scepAction(). A challenge.");
      return { ok: true, id: made.id, challenge: made.challenge,
               profile: made.profile, expiresAt: made.expiresAt,
               target: made.target, entryUri: core.entryUri(made.target),
               url: url, plainUrl: plainUrl,
               hint: this.sscepHint(plainUrl, made.challenge, made.target,
                                    made.profile),
               message: 'A challenge password was created for ' +
                        core.entryUri(made.target) + ' (' + made.profile +
                        '). It is shown once.' };
    }
    if (action === 'delete-challenge') {
      const gone = core.deleteScepChallenge(value.id, actor);
      if (!gone.ok) {
        log.debug("Leaving ScepConsole.scepAction(). No such challenge.");
        return this.refused(errorCodes.codeOf(gone) || 'STS-SCEP-0061',
                            gone.errors);
      }
      log.debug("Leaving ScepConsole.scepAction(). Deleted.");
      return { ok: true, id: gone.id, entryUri: core.entryUri(gone.entry),
               message: 'The challenge ' + gone.id + ' is deleted.' };
    }
    if (action === 'reissue-ra') {
      const made = await ra.ensure(realms.currentId(), { force: true });
      if (!made.ok) {
        log.debug("Leaving ScepConsole.scepAction(). The RA was not " +
                  "re-issued.");
        return this.refused(errorCodes.codeOf(made) || 'STS-SCEP-0006',
                            made.errors);
      }
      log.debug("Leaving ScepConsole.scepAction(). Re-issued.");
      return { ok: true, ra: ra.describe(realms.currentId()),
               message: 'The SCEP RA certificate was re-issued; the one it ' +
                        'replaces is on the SCEP Issuing CA\'s CRL as ' +
                        'superseded. Clients fetch it again with GetCACert.' };
    }
    if (action === 'revoke-certificate') {
      const reason = value.reason || 'unspecified';
      const done = await core.revokeEnrolled(value.serial, reason, actor,
                                             { family: 'scep' });
      if (!done.ok) {
        log.debug("Leaving ScepConsole.scepAction(). Not revoked.");
        return this.refused(errorCodes.codeOf(done) || 'STS-SCEP-0063',
                            done.errors);
      }
      monitor.record('scep', { operation: 'revoke-certificate',
                               outcome: 'revoked', status: HttpStatus.OK,
                               principal: actor || ctx.via || '',
                               target: core.entryUri(done.entry),
                               serialHex: done.serialHex });
      log.debug("Leaving ScepConsole.scepAction(). Revoked.");
      return { ok: true, serialHex: done.serialHex,
               entryUri: core.entryUri(done.entry), reason: done.reason,
               message: 'Certificate ' + done.serialHex + ' is revoked (' +
                        done.reason + ') and on the SCEP Issuing CA\'s CRL.' };
    }
    const entry = this.entryOf(value);
    const changed = action === 'add-host-name'
      ? core.addHostName(entry, value.hostName, actor)
      : core.removeHostName(entry, value.hostName, actor);
    if (!changed.ok) {
      log.debug("Leaving ScepConsole.scepAction(). The host name was refused.");
      return this.refused(errorCodes.codeOf(changed) || 'STS-SCEP-0061',
                          changed.errors);
    }
    log.debug("Leaving ScepConsole.scepAction(). Host names changed.");
    return { ok: true, entryUri: core.entryUri(entry),
             hostNames: changed.hostNames,
             message: 'The host names of ' + core.entryUri(entry) +
                      ' are now ' +
                      (changed.hostNames.join(', ') || 'none') + '.' };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<ScepConsole>(
  'scep/scep_console',
  () => new ScepConsole(ScepConsole.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The SCEP view model the console pages and the management API both answer
 * from.
 *
 * The exports forward to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  ScepConsole: ScepConsole,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: ScepConsole): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  SCEP_ACTIONS: SCEP_ACTIONS,
  ACTION_SCHEMAS: ACTION_SCHEMAS,
  REVOKE_REASONS: REVOKE_REASONS,
  EXCEPTIONS: EXCEPTIONS,
  queryOf: slot.forward('queryOf'),
  actorOf: slot.forward('actorOf'),
  scepView: slot.forward('scepView'),
  scepMonitorView: slot.forward('scepMonitorView'),
  scepAction: slot.forward('scepAction')
};
