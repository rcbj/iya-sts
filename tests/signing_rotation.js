// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: signing_rotation.js
//
// ===========================================================================
// SIGNING KEY ROTATION ON THE SCHEDULER (#42 P3, 2026-09-22).
//
// `tests/key_generations.js` holds the generations to their promises — a
// next key published, a promotion, a retirement. This file holds
// `common/signing_rotation.ts`, which decides WHEN, to its:
//
//   A. THE JOBS. `signing.rotate` and `signing.retire` are realm-scoped
//      cluster jobs, and rotation is OFF in development mode and at an
//      interval of 0, saying why.
//   B. THE SCHEDULE. A key set is made with a next key for every unit it
//      holds. A run rotates nothing while those keys are inside their
//      interval; a run a whole interval later promotes every unit, and the
//      refresh-token encryption keys with them (D7).
//   C. THE GRACE. A retired key verifies at least as long as the longest
//      thing it could have signed — a client's own longer refresh token
//      included — and the credential signer's for as long as a credential
//      lives (D3); `signing.retiredKeyGraceDays` only ever lengthens it.
//   D. THE CREDENTIAL SIGNER'S INTERVAL (D3): its own when no token setting
//      signs with its unit, the token interval when one does.
//   E. REFRESH TOKENS (D7). A refresh token sealed before the rotation still
//      opens after it, and a new one is sealed under the new keys; past the
//      grace the old one is refused.
//   F. RETIRE. Past the grace `retireDue()` drops every retired key and
//      supersedes its certificate on its Issuing CA's list.
//   G. THE RECORD. One audit row per act, and the Shared Signals notice (D4)
//      names the signing keys and never the refresh-token keys.
//   H. AN EMERGENCY (#48): new keys rather than the published next ones, no
//      retired key kept, certificates revoked for keyCompromise, refresh
//      tokens refused at once, every session ended.
//   J. A certificate the realm was publishing stays known to its OCSP
//      responder through a retirement and the re-certification after it (#185).
//   K. A REVOKED LIVE CERTIFICATE (#1392). Revoking the current certificate
//      promotes the published next key and retires the old one; past the
//      grace the key leaves and the CRL keeps the first reason. Revoking the
//      next certificate replaces that next key and leaves the current signer.
//   I. THE REQUEST. An unknown unit and an unconfirmed emergency are
//      refused; a rotation asked for is a queued run.
//
// In a child process, with the whole stack and a clock the test moves.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'signing_rotation',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.SR_ROOT;
  const OUT = process.env.SR_OUT;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const DAY = 86400000;

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const helpers = require(ROOT + '/common/helpers');
    const realms = require(ROOT + '/common/realms');
    const config = require(ROOT + '/common/config');
    const audit = require(ROOT + '/common/audit');
    const applications = require(ROOT + '/common/applications');
    const scheduler = require(ROOT + '/cluster/scheduler');
    const rotation = require(ROOT + '/common/signing_rotation');
    const rtCrypto = require(ROOT + '/oauth-oidc/refresh_token_crypto');
    const revocation = require(ROOT + '/common/pki_revocation');
    const pki = require(ROOT + '/common/pki');
    const events = require(ROOT + '/ssf/ssf_events');
    const REALM = realms.DEFAULT_ID;
    // The hierarchy, as `service_state.ts` builds it, so every key has a
    // certificate for a retirement to supersede.
    await require(ROOT + '/common/keystore').start();
    const started = await pki.start({ realmIds: [''],
      keySetFor: function (id) { return helpers.stsKeysFor.of(id); },
      keySetHeldFor: function () { return false; } });
    note(started.ok, 'the certificate hierarchy is built',
         JSON.stringify(started));
    const keysNow = function () {
      return helpers.stsKeysFor.of(REALM);
    };
    const nextOf = function (unit) {
      return helpers.standbyOf(keysNow(), unit).filter(function (one) {
        return one.role === 'next';
      })[0];
    };

    // --- A. the jobs -----------------------------------------------------------
    const rotate = scheduler.job('signing.rotate');
    const retire = scheduler.job('signing.retire');
    note(rotate && retire && rotate.scope === 'realm' &&
         retire.scope === 'realm' && rotate.kind === 'cluster' &&
         retire.kind === 'cluster' &&
         rotate.owner === 'common/signing_rotation.ts',
         'A1. signing.rotate and signing.retire are realm-scoped cluster jobs',
         JSON.stringify(rotate && { scope: rotate.scope, kind: rotate.kind }));
    note(/development mode/.test(scheduler.scheduler.offReason(rotate,
                                                               REALM)),
         'A2. rotation is OFF in development mode, and says why',
         scheduler.scheduler.offReason(rotate, REALM));
    const now = scheduler.job('signing.rotate-now');
    note(now && now.manualOnly && now.scope === 'realm' &&
         scheduler.scheduler.offReason(now, REALM) === '',
         'A2a. signing.rotate-now is manual only and ON in development mode, ' +
         'so a rotation can be asked for there',
         now && scheduler.scheduler.offReason(now, REALM));
    note(rotate && now && retire && rotate.exclusiveGroup &&
         rotate.exclusiveGroup === now.exclusiveGroup &&
         retire.exclusiveGroup === now.exclusiveGroup,
         'A2b. signing.rotate, signing.rotate-now and signing.retire share ' +
         'one exclusive group, so no two of them run at once in a realm, on ' +
         'any node (#1392)',
         JSON.stringify([rotate && rotate.exclusiveGroup,
                         now && now.exclusiveGroup,
                         retire && retire.exclusiveGroup]));

    // A SigningRotation of the test's own: product mode, a clock it moves,
    // and a Shared Signals stand-in that records the notice.
    let clock = Date.now();
    const notices = [];
    const Cls = rotation.SigningRotation;
    const own = new Cls(Object.assign(Cls.defaultDeps(), {
      mode: function () {
        return { rotatesSigningKeys: function () { return true; } };
      },
      ssf: function () {
        return { signingKeyRotated: function (n) {
          notices.push(n);
          return Promise.resolve({ sent: 0 });
        } };
      },
      now: function () { return clock; }
    }));
    note(own.offReason() === '', 'A3. in product mode it is on');
    config.setOverride('signing.rotationIntervalDays', 0);
    note(/rotationIntervalDays is 0/.test(own.offReason()),
         'A4. and an interval of 0 switches it off', own.offReason());
    config.clearOverride('signing.rotationIntervalDays');

    // A realm that has not made its key set has nothing to rotate or retire,
    // and the two jobs must not MAKE one: that is a synchronous RSA
    // generation on the thread, once per realm per minute, and with a few
    // hundred realms it held the event loop for tens of seconds (2026-09-29).
    const bare = 'srbare' + Date.now().toString(36);
    realms.create({ id: bare, name: 'rotation, no keys' });
    const bareRotate = await own.rotateDue(bare);
    const bareRetire = await own.retireDue(bare);
    note(!helpers.stsKeysFor.existing().has(bare) &&
         bareRotate.minted.length === 0 && bareRetire.dropped.length === 0,
         'A5. a realm with no key set yet is left without one by both jobs',
         JSON.stringify({ made: helpers.stsKeysFor.existing().has(bare),
                          rotate: bareRotate, retire: bareRetire }));

    // --- B. the schedule ---------------------------------------------------------
    const units = helpers.signingUnitsOf(keysNow()).map(function (u) {
      return u.unit;
    });
    const joseBefore = keysNow().kid;
    const first = await own.rotateDue(REALM);
    const missingNext = units.filter(function (unit) {
      return !nextOf(unit);
    });
    note(first.rotated.length === 0 && missingNext.length === 0 &&
         (first.minted.length === 0 || first.minted.length === units.length),
         'B1. every unit has a next key — minted with the set, or by this ' +
         'run — and the run rotates nothing',
         JSON.stringify({ minted: first.minted.length, units: units.length,
                          missing: missingNext.length,
                          rotated: first.rotated.length }));
    const second = await own.rotateDue(REALM);
    note(second.minted.length === 0 && second.rotated.length === 0,
         'B2. a second run in the same interval does nothing',
         JSON.stringify(second));
    const nextJose = nextOf('jose:RS256');
    const refreshBefore = helpers.refreshTokenKeysFor(keysNow()).secretKid;
    const nowS = Math.floor(Date.now() / 1000);
    const oldToken = rtCrypto.seal(helpers.signJwt({ sub: 'sr-alice',
      typ: 'Refresh', jti: 'sr-1', iat: nowS, exp: nowS + 3600 }));
    clock += own.intervalMs('jose:RS256') + 60000;
    const third = await own.rotateDue(REALM);
    const rotatedUnits = third.rotated.map(function (r) { return r.unit; });
    note(keysNow().kid === (nextJose && nextJose.kid) &&
         rotatedUnits.indexOf('jose:RS256') >= 0 &&
         rotatedUnits.indexOf('xml:RS256') >= 0,
         'B3. a whole interval later the next keys are promoted',
         JSON.stringify(rotatedUnits));
    note(rotatedUnits.indexOf('refresh:enc') >= 0 &&
         helpers.refreshTokenKeysFor(keysNow()).secretKid !== refreshBefore,
         'B4. and the refresh-token encryption keys rotate with them (D7)');
    note(keysNow().kid !== joseBefore, 'B5. the JOSE signer is a new key');

    // --- C. the grace ---------------------------------------------------------------
    const retiredJose = helpers.standbyOf(keysNow(), 'jose:RS256')
      .filter(function (one) { return one.kid === joseBefore; })[0];
    const refreshTtl = Number(config.value('oauth2.refreshTokenTtlS')) * 1000;
    note(retiredJose && retiredJose.role === 'retired' &&
         Number(retiredJose.retiredUntil) - Number(retiredJose.retiredAt) >=
           refreshTtl,
         'C1. the retired JOSE key verifies at least as long as a refresh ' +
         'token lives', JSON.stringify(retiredJose && {
           grace: retiredJose.retiredUntil - retiredJose.retiredAt,
           refreshTtl: refreshTtl }));
    const baseGrace = own.graceMs('jose:RS256');
    const CLIENT = 'sr-long-client';
    applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2'],
      fields: { oauthClientId: CLIENT,
                oauthRefreshTokenTtlS: String(refreshTtl / 1000 * 10) } });
    const raised = own.graceMs('jose:RS256') >= refreshTtl * 10;
    note(raised === true,
         'C2. a client whose own refresh tokens live longer lengthens the ' +
         'grace', String(raised) + ' base=' + baseGrace);
    config.setOverride('signing.retiredKeyGraceDays', 3650);
    note(own.graceMs('jose:RS256') >= 3650 * DAY,
         'C3. signing.retiredKeyGraceDays lengthens it');
    config.clearOverride('signing.retiredKeyGraceDays');
    config.setOverride('oid4vci.credentialSigningAlgorithm', 'ES256K');
    const vcUnit = own.credentialUnit();
    // Ten years, far past every token lifetime, so the difference is the
    // credential's alone.
    config.setOverride('oid4vci.credentialLifetimeS', 315360000);
    const credLife = 315360000 * 1000;
    note(vcUnit === 'jose:ES256K:secp256k1' &&
         own.graceMs(vcUnit) >= credLife &&
         own.graceMs('jose:RS256') < credLife,
         'C4. the credential signer\'s grace outlasts every credential (D3), ' +
         'and no other unit\'s is stretched by it',
         vcUnit + ' ' + own.graceMs(vcUnit) + ' >= ' + credLife + ' > ' +
         own.graceMs('jose:RS256'));
    config.clearOverride('oid4vci.credentialLifetimeS');

    // --- D. the credential signer's interval --------------------------------------
    note(own.intervalMs(vcUnit) ===
           Number(config.value('signing.credentialRotationIntervalDays')) *
           DAY,
         'D1. a credential signer no token setting uses keeps its own, ' +
         'longer interval', own.intervalMs(vcUnit));
    config.setOverride('ssf.signingAlgorithm', 'ES256K');
    note(own.intervalMs(vcUnit) ===
           Number(config.value('signing.rotationIntervalDays')) * DAY,
         'D2. one a token setting signs with keeps the token interval',
         own.intervalMs(vcUnit));
    config.clearOverride('ssf.signingAlgorithm');
    config.clearOverride('oid4vci.credentialSigningAlgorithm');
    note(own.intervalMs('jose:RS256') ===
           Number(config.value('signing.rotationIntervalDays')) * DAY,
         'D3. and RS256, the default credential algorithm, is the token ' +
         'signer\'s interval');

    // --- E. refresh tokens ------------------------------------------------------------
    let opened = '';
    try {
      opened = rtCrypto.open(oldToken);
    } catch {
      // An unopenable token is the finding; the note below reports it.
      opened = '';
    }
    note(opened.split('.').length === 3,
         'E1. a refresh token sealed before the rotation still opens');
    const newToken = rtCrypto.seal(helpers.signJwt({ sub: 'sr-alice',
      typ: 'Refresh', jti: 'sr-2', iat: nowS, exp: nowS + 3600 }));
    const header = JSON.parse(Buffer.from(newToken.split('.')[0], 'base64url')
      .toString('utf8'));
    const cur = helpers.refreshTokenKeysFor(keysNow());
    note([cur.secretKid, cur.rsa.publicJwk.kid, cur.ec.publicJwk.kid]
      .indexOf(header.kid) >= 0,
         'E2. a new one is sealed under the new keys', header.kid);

    // --- F. retire --------------------------------------------------------------------
    const retiredXml = helpers.standbyOf(keysNow(), 'xml:RS256')
      .filter(function (one) { return one.role === 'retired'; })[0];
    const scope = String(keysNow().realm || REALM);
    const joseCert = pki.certificateFor(scope, 'jose', 'RS256', joseBefore);
    // The keys were retired on the real clock (`helpers.js` stamps them), so
    // the retirement is asked on it too.
    const early = await own.retireDue(REALM, { nowMs: function () {
      return Date.now();
    } });
    note(early.dropped === 0, 'F1. inside the grace nothing is dropped',
         JSON.stringify(early));
    clock = Math.max(Number(retiredJose.retiredUntil),
                     Number(retiredXml && retiredXml.retiredUntil) || 0) + 1;
    const late = await own.retireDue(REALM, { nowMs: function () {
      return clock;
    } });
    note(late.dropped >= 2 &&
         !helpers.standbyOf(keysNow(), 'jose:RS256').some(function (one) {
           return one.kid === joseBefore;
         }) &&
         !helpers.standbyOf(keysNow(), 'xml:RS256').some(function (one) {
           return retiredXml && one.kid === retiredXml.kid;
         }),
         'F2. past the grace every retired key is dropped',
         JSON.stringify(late));
    const listed = joseCert && revocation.listFor(scope, 'jose')
      .some(function (one) {
        return String(one.serialHex).replace(/^0+/, '').toLowerCase() ===
               String(joseCert.serialHex).replace(/^0+/, '').toLowerCase() &&
               one.reason === 'superseded';
      });
    note(listed && late.superseded >= 1,
         'F3. and its certificate is superseded on the Issuing CA\'s list',
         JSON.stringify({ cert: !!joseCert, superseded: late.superseded }));
    let refused = '';
    try {
      rtCrypto.open(oldToken);
      refused = 'it opened';
    } catch (e) {
      refused = String(e && e.message);
    }
    note(/rotated|not issued/.test(refused),
         'E3. past the grace the old refresh token is refused', refused);

    // --- G. the record -----------------------------------------------------------------
    const rows = audit.list();
    note(rows.some(function (r) { return r.action === 'keys.rotate'; }) &&
         rows.some(function (r) { return r.action === 'keys.retire'; }),
         'G1. one audit row for the rotation and one for the retirement');
    const n = notices[notices.length - 1] || {};
    note(n.realm === REALM && n.reason === 'scheduled' &&
         (n.rotated || []).length >= 2 &&
         !(n.rotated || []).some(function (r) {
           return r.unit === 'refresh:enc';
         }),
         'G2. the Shared Signals notice names the signing keys and never ' +
         'the refresh-token keys', JSON.stringify(n.rotated &&
                                                  n.rotated.map(function (r) {
                                                    return r.unit;
                                                  })));
    const row = events.EVENT_BY_URI[events.SIGNING_KEY_ROTATED];
    note(row && row.subject === 'none' && row.family === 'sts',
         'G3. the event is this service\'s own, with no subject');

    // --- H. an emergency (#48) ---------------------------------------------------
    const authn = require(ROOT + '/authn/authn');
    // A sign-in without a response object — tests/scheduler_jobs.js's shape.
    const session = authn.startSession({ set: function () {}, req: null },
      'sr-emergency', ['pwd'], '1', 'OAuth 2.0 / OIDC');
    const sessionId = session && session.id;
    // A retired key to be there: an ordinary rotation first.
    await own.rotate(REALM, { units: ['jose:RS256'], reason: 'requested' });
    const retiredBefore = helpers.standbyOf(keysNow(), 'jose:RS256')
      .filter(function (one) { return one.role === 'retired'; });
    note(retiredBefore.length >= 1,
         'H0. before the emergency the unit has a retired key');
    const beforeKid = keysNow().kid;
    const beforeNext = nextOf('jose:RS256');
    // The key that rotation made current is certified a moment AFTER it
    // (`certifyLater()`), so its certificate is waited for, not assumed.
    let beforeCert = null;
    for (let i = 0; i < 200 && !beforeCert; i++) {
      beforeCert = pki.certificateFor(scope, 'jose', 'RS256', beforeKid);
      if (!beforeCert) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    }
    const sealed = rtCrypto.seal(helpers.signJwt({ sub: 'sr-alice',
      typ: 'Refresh', jti: 'sr-3', iat: nowS, exp: nowS + 3600 }));
    const em = await own.rotate(REALM, { emergency: true,
                                         reason: 'emergency' });
    note(keysNow().kid !== beforeKid &&
         keysNow().kid !== (beforeNext && beforeNext.kid),
         'H1. an emergency replaces the key with a NEW one, not the ' +
         'published next key (stored beside the compromised one)',
         beforeKid + ' -> ' + keysNow().kid);
    note(!helpers.standbyOf(keysNow(), 'jose:RS256').some(function (one) {
      return one.kid === beforeKid || one.role === 'retired';
    }), 'H2. and keeps NO retired key of the unit: nothing it signed ' +
        'verifies any more');
    const compromised = beforeCert && revocation.listFor(scope, 'jose')
      .some(function (one) {
        return String(one.serialHex).replace(/^0+/, '').toLowerCase() ===
               String(beforeCert.serialHex).replace(/^0+/, '').toLowerCase() &&
               one.reason === 'keyCompromise';
      });
    note(compromised && em.revoked >= 1,
         'H3. its certificate is revoked for keyCompromise, not superseded',
         JSON.stringify({ revoked: em.revoked, cert: !!beforeCert }));
    let sealedOpened = true;
    try {
      rtCrypto.open(sealed);
    } catch {
      // Refusing to open it is the behaviour under test.
      sealedOpened = false;
    }
    note(!sealedOpened,
         'H4. a refresh token sealed before it is refused at once');
    note(em.sessionsEnded >= 1 && !authn.sessionById(sessionId),
         'H5. every session of the realm is ended',
         JSON.stringify({ ended: em.sessionsEnded, id: sessionId }));
    const last = notices[notices.length - 1] || {};
    note(last.reason === 'emergency',
         'H6. the Shared Signals notice says emergency', last.reason);
    note(audit.list().some(function (r) {
      return r.action === 'keys.rotate.emergency';
    }), 'H7. with an audit row of its own');

    // --- I. what the console and the API ask for ------------------------------------
    const unknown = own.requestRotation(REALM, { units: ['jose:nope'] });
    note(!unknown.ok && unknown.errorCode === 'STS-KEYS-0065',
         'I1. an unknown unit is refused, naming the units', unknown.why);
    const unconfirmed = own.requestRotation(REALM, { emergency: true });
    note(!unconfirmed.ok && unconfirmed.errorCode === 'STS-KEYS-0066',
         'I2. an emergency without confirm: "compromised" is refused',
         unconfirmed.why);
    const queued = own.requestRotation(REALM, { units: ['xml:RS256'] });
    note(queued.ok && /^m-/.test(queued.runId || ''),
         'I3. a rotation asked for is a queued run of signing.rotate-now',
         JSON.stringify(queued));
    const view = own.rotationView(REALM);
    note(view && view.units.some(function (u) {
      return u.unit === 'jose:RS256' && u.current === keysNow().kid;
    }) && view.refresh && typeof view.refresh.graceDays === 'number',
         'I4. the rotation view names every unit\'s current key');

    // --- J. a published certificate stays known through a retirement (#185) ---
    // `sts_pki_distribution_points` collected a realm's certificates, the
    // hourly signing.retire ran in the middle, and the responder answered
    // UNKNOWN for the JOSE and XML certificates it had collected seconds
    // before. A certificate this service published is `good` while it is
    // current and `revoked` once replaced — never unknown.
    const settled = async function () {
      for (let i = 0; i < 40; i++) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    };
    await own.rotate(REALM, { units: ['xml:RS256'], reason: 'requested' });
    await settled();
    const published = ['jose', 'xml'].map(function (useCase) {
      const cert = pki.certificateFor(scope, useCase, 'RS256');
      return { useCase: useCase, serial: cert && cert.serialHex };
    });
    const slotsOf = function () {
      const certs = (pki.rawRowFor(scope) || {}).certs || {};
      const out = {};
      Object.keys(certs).filter(function (k) {
        return /RS256/.test(k);
      }).forEach(function (k) {
        out[k] = certs[k].serialHex + '/' + certs[k].kid;
      });
      return out;
    };
    const slotsBefore = slotsOf();
    const retiring = await own.retireDue(REALM, { nowMs: function () {
      return Date.now() + 400 * DAY;
    } });
    await settled();
    const normal = function (hex) {
      return String(hex || '').replace(/^0+/, '').toLowerCase();
    };
    const lost = published.filter(function (one) {
      const known = revocation.issuedHere(scope, one.useCase, one.serial) ||
        revocation.listFor(scope, one.useCase).some(function (r) {
          return normal(r.serialHex) === normal(one.serial);
        });
      return !one.serial || !known;
    });
    note(retiring.dropped >= 1 && lost.length === 0,
         'J1. a retirement and the re-certification after it leave every ' +
         'certificate the realm was publishing known to its responder — ' +
         'good, or revoked, never unknown',
         JSON.stringify({ dropped: retiring.dropped, published: published,
                          lost: lost, before: slotsBefore,
                          after: slotsOf() }));

    // J2. THE SAME, WITHOUT THE RACE. J1 failed only when the plain slot had
    // been re-certified after its key's standby certificate was issued, and
    // a later certifyKeySet() then ADOPTED the standby record over it,
    // dropping the newer serial from the register (the cluster mode on
    // 74c99421). Here that order is made rather than waited for: a fresh
    // certificate over the current XML key in the plain slot, then
    // certifyKeySet(), which adopts the generation slot's record.
    const xmlKey = keysNow().xmlKey || {};
    const xmlSpec = function (standby) {
      return {
        slot: 'RS256', alg: 'RS256', keyAlg: 'rsa-2048', kid: xmlKey.kid,
        generationSlot: standby, label: 'XML signing (RS256)',
        commonName: 'XML signing (RS256)',
        publicKeyPem: require('crypto').createPublicKey(xmlKey.privateKeyPem)
          .export({ type: 'spki', format: 'pem' }),
        keyUsage: ['digitalSignature', 'nonRepudiation', 'keyEncipherment']
      };
    };
    // The standby certificate first, as a `next` key has one before it is
    // promoted; then a newer one in the plain slot.
    const standby = await pki.certify(scope, 'xml', xmlSpec(true));
    note(standby.ok, 'J2 precondition: the current XML key is given a ' +
         'certificate in its own generation slot',
         JSON.stringify(standby.errors || ''));
    const recert = await pki.certify(scope, 'xml', xmlSpec(false));
    const recertSerial = recert.ok && recert.record &&
      recert.record.serialHex;
    await pki.certifyKeySet(REALM, keysNow());
    const adopted = pki.certificateFor(scope, 'xml', 'RS256');
    note(!!recertSerial && !!adopted &&
         normal(adopted.serialHex) !== normal(recertSerial) &&
         revocation.issuedHere(scope, 'xml', recertSerial),
         'J2. a certificate the plain slot held stays known when the ' +
         'standby record is adopted over it',
         JSON.stringify({ recertified: recertSerial,
                          adopted: adopted && adopted.serialHex }));

    // --- K. a revoked live certificate rotates (#1392) -------------------
    // The current certificate promotes the published next key. The next
    // certificate is replaced, and the current signer stays.
    const joseKidNow = keysNow().kid;
    const joseNextNow = nextOf('jose:RS256');
    let joseCertNow = null;
    let joseNextCert = null;
    for (let k = 0; k < 200 && (!joseCertNow || !joseNextCert); k++) {
      joseCertNow = pki.certificateFor(scope, 'jose', 'RS256', joseKidNow);
      joseNextCert = joseNextNow && pki.certificateFor(scope, 'jose',
        'RS256', joseNextNow.kid);
      if (!joseCertNow || !joseNextCert) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    }
    const liveSlot = joseCertNow &&
      own.signingSlotForSerial(scope, joseCertNow.serialHex);
    note(liveSlot && liveSlot.role === 'current' &&
         liveSlot.unit === 'jose:RS256' && joseNextNow,
         'K1. the current JOSE certificate is the live signing slot, and ' +
         'a next key is already published',
         JSON.stringify(liveSlot));
    const revokedLive = revocation.revoke(scope, 'jose', {
      serialHex: joseCertNow && joseCertNow.serialHex,
      reason: 'keyCompromise'
    });
    const promoted = await own.rotate(REALM, {
      units: ['jose:RS256'], reason: 'revoked', retireReason: 'revoked'
    });
    const retiredLive = helpers.standbyOf(keysNow(), 'jose:RS256')
      .filter(function (one) { return one.kid === joseKidNow; })[0];
    note(revokedLive.ok && !revokedLive.already && joseNextNow &&
         keysNow().kid === joseNextNow.kid &&
         retiredLive && retiredLive.role === 'retired' &&
         retiredLive.reason === 'revoked' &&
         promoted.rotated.some(function (one) {
           return one.unit === 'jose:RS256';
         }),
         'K2. revoking the live certificate promotes the next key and ' +
         'retires the old one as revoked',
         joseKidNow + ' -> ' + keysNow().kid + ' ' +
         (retiredLive && retiredLive.reason));
    const afterGrace = await own.retireDue(REALM, { nowMs: function () {
      return Date.now() + 400 * DAY;
    } });
    await settled();
    const still = joseCertNow && revocation.isRevoked(scope, 'jose',
      joseCertNow.serialHex);
    note(afterGrace.dropped >= 1 &&
         !helpers.standbyOf(keysNow(), 'jose:RS256').some(function (one) {
           return one.kid === joseKidNow;
         }) && still && still.reason === 'keyCompromise',
         'K3. past the grace the retired key leaves, and the CRL keeps ' +
         'the first reason',
         JSON.stringify({ dropped: afterGrace.dropped,
                          reason: still && still.reason }));
    const currentAfter = keysNow().kid;
    const nextAfter = nextOf('jose:RS256');
    let nextCertAfter = null;
    for (let n = 0; n < 200 && nextAfter && !nextCertAfter; n++) {
      nextCertAfter = pki.certificateFor(scope, 'jose', 'RS256',
        nextAfter.kid);
      if (!nextCertAfter) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    }
    const nextSlot = nextCertAfter &&
      own.signingSlotForSerial(scope, nextCertAfter.serialHex);
    const revokedNext = revocation.revoke(scope, 'jose', {
      serialHex: nextCertAfter && nextCertAfter.serialHex,
      reason: 'keyCompromise'
    });
    const replaced = await own.replaceRevokedNext(REALM, {
      units: ['jose:RS256'], reason: 'keyCompromise',
      trigger: 'revoked next certificate'
    });
    const nextNow = nextOf('jose:RS256');
    note(revokedNext.ok && nextSlot && nextSlot.role === 'next' &&
         keysNow().kid === currentAfter && nextAfter && nextNow &&
         nextNow.kid !== nextAfter.kid &&
         !helpers.standbyOf(keysNow(), 'jose:RS256').some(function (one) {
           return one.kid === nextAfter.kid;
         }) &&
         (replaced.replaced || []).some(function (one) {
           return one.unit === 'jose:RS256';
         }) &&
         audit.list().some(function (row) {
           return row.action === 'keys.next-replaced';
         }),
         'K4. revoking the next certificate replaces that next key and ' +
         'leaves the current signer',
         JSON.stringify({ current: keysNow().kid,
                          next: nextNow && nextNow.kid }));

    // --- K5–K7. through the console's revoke, and what a queued run finds --
    // The revoke queues a run naming the KEY. Revoking the current and then
    // the next certificate before either run starts must not promote the
    // revoked next key, and the second run finds its key gone and leaves
    // the fresh next alone.
    const pkiAdmin = require(ROOT + '/admin-ui/pki_admin');
    const certOf = async function (kid) {
      let held = null;
      for (let w = 0; w < 200 && !held; w++) {
        held = pki.certificateFor(scope, 'jose', 'RS256', kid);
        if (!held) {
          await new Promise(function (r) { setTimeout(r, 50); });
        }
      }
      return held;
    };
    const runOf = async function (answer) {
      const id = (/\((m-[^)]+)\)/.exec(String(answer && answer.why)) ||
                  [])[1];
      return id ? scheduler.findRun(id) : null;
    };
    const runBody = function (run) {
      return scheduler.job('signing.rotate-now').run({
        realm: REALM, params: run && run.params, requestedBy: '',
        trigger: 'manual' });
    };
    const k5Current = keysNow().kid;
    const k5Next = nextOf('jose:RS256');
    const k5CurrentCert = await certOf(k5Current);
    const k5NextCert = k5Next && await certOf(k5Next.kid);
    const revokeCurrent = await pkiAdmin.pkiAction({
      action: 'revoke-certificate', scope: scope, ca: 'jose',
      serialHex: k5CurrentCert && k5CurrentCert.serialHex,
      reason: 'superseded' });
    const revokeNext = await pkiAdmin.pkiAction({
      action: 'revoke-certificate', scope: scope, ca: 'jose',
      serialHex: k5NextCert && k5NextCert.serialHex,
      reason: 'superseded' });
    const runCurrent = await runOf(revokeCurrent);
    const runNext = await runOf(revokeNext);
    note(runCurrent && runNext && runCurrent.params &&
         runCurrent.params.kid === k5Current && runNext.params &&
         runNext.params.kid === (k5Next && k5Next.kid),
         'K5. each console revoke queues a run of signing.rotate-now naming ' +
         'the revoked key',
         JSON.stringify({ current: runCurrent && runCurrent.params,
                          next: runNext && runNext.params,
                          why: revokeCurrent && revokeCurrent.why }));
    await runBody(runCurrent);
    const k5Signer = keysNow().kid;
    const k5SignerCert = await certOf(k5Signer);
    const freshNext = nextOf('jose:RS256');
    note(k5Signer !== k5Current && k5Next && k5Signer !== k5Next.kid &&
         k5SignerCert && !revocation.isRevoked(scope, 'jose',
                                               k5SignerCert.serialHex),
         'K6. the current key\'s run does not promote a next key whose ' +
         'certificate was revoked while the run waited: a fresh key signs',
         JSON.stringify({ was: k5Current, revokedNext: k5Next && k5Next.kid,
                          now: k5Signer }));
    const nextRun = await runBody(runNext);
    note(nextRun && nextRun.skipped && keysNow().kid === k5Signer &&
         freshNext && nextOf('jose:RS256') &&
         nextOf('jose:RS256').kid === freshNext.kid,
         'K6a. the next key\'s run finds that key gone and replaces nothing',
         JSON.stringify({ skipped: nextRun && nextRun.skipped,
                          next: nextOf('jose:RS256') &&
                                nextOf('jose:RS256').kid }));

    // A revocation whose rotation was never queued (STS-KEYS-0297, or a
    // revoke made before this change) is queued by revoking again.
    const k7Cert = await certOf(k5Signer);
    revocation.revoke(scope, 'jose', {
      serialHex: k7Cert && k7Cert.serialHex, reason: 'superseded' });
    const again = await pkiAdmin.pkiAction({
      action: 'revoke-certificate', scope: scope, ca: 'jose',
      serialHex: k7Cert && k7Cert.serialHex, reason: 'superseded' });
    const againRun = await runOf(again);
    if (againRun) {
      await runBody(againRun);
    }
    note(again && again.ok && again.already && againRun &&
         againRun.params && againRun.params.kid === k5Signer &&
         keysNow().kid !== k5Signer,
         'K7. revoking a live certificate again queues the rotation the ' +
         'first revoke did not',
         JSON.stringify({ why: again && again.why, now: keysNow().kid }));

    // The hourly rotation never promotes a next key whose certificate is
    // revoked: it replaces it, and does not promote the fresh one that run.
    const k8Current = keysNow().kid;
    const k8Next = nextOf('jose:RS256');
    const k8NextCert = k8Next && await certOf(k8Next.kid);
    revocation.revoke(scope, 'jose', {
      serialHex: k8NextCert && k8NextCert.serialHex, reason: 'keyCompromise'
    });
    await own.rotateDue(REALM, { nowMs: function () {
      return Date.now() + 400 * DAY;
    } });
    const k8After = nextOf('jose:RS256');
    note(keysNow().kid === k8Current && k8Next && k8After &&
         k8After.kid !== k8Next.kid,
         'K8. the hourly rotation replaces a revoked next key rather than ' +
         'promoting it',
         JSON.stringify({ current: keysNow().kid, was: k8Current,
                          next: k8After && k8After.kid }));

    // --- K9–K10. the retired key publishes the certificate revoked --------
    // A key whose live certificate an administrator revoked is never
    // certified again: not by the run's own next-key replace, not by a
    // plain certifyKeySet() in the window, not by the promotion. Both
    // orders of revoking the current and the next certificate, on a key
    // an emergency made current (no generation slot of its own).
    const publishedFor = function (kid) {
      return pki.certificateFor(scope, 'jose', 'RS256', kid);
    };
    const bothRevoked = async function (label, nextFirst) {
      // A key that became current without having been a next key first —
      // the set's first key, or an emergency's — has no certificate in a
      // generation slot of its own to fall back on, so a certification in
      // the window would put a fresh one in the plain slot, and promotion
      // would carry that one into the retired key's slot (the review's
      // reproduction, on K2's key).
      await own.rotate(REALM, { units: ['jose:RS256'], emergency: true,
                                reason: 'emergency' });
      for (let w = 0; w < 200 && !nextOf('jose:RS256'); w++) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
      const cur = keysNow().kid;
      const nxt = nextOf('jose:RS256');
      const curCert = await certOf(cur);
      const nxtCert = nxt && await certOf(nxt.kid);
      const revokeOf = function (cert) {
        return pkiAdmin.pkiAction({
          action: 'revoke-certificate', scope: scope, ca: 'jose',
          serialHex: cert && cert.serialHex, reason: 'superseded' });
      };
      const first = await revokeOf(nextFirst ? nxtCert : curCert);
      const second = await revokeOf(nextFirst ? curCert : nxtCert);
      const firstRun = await runOf(first);
      const secondRun = await runOf(second);
      // The window the review reproduced: anything that certifies the set
      // while the current key's run has not yet retired it.
      await runBody(nextFirst ? firstRun : secondRun);
      await settled();
      await pki.certifyKeySet(REALM, keysNow());
      const inWindow = publishedFor(cur);
      await runBody(nextFirst ? secondRun : firstRun);
      await settled();
      await pki.certifyKeySet(REALM, keysNow());
      const retired = helpers.standbyOf(keysNow(), 'jose:RS256')
        .filter(function (one) { return one.kid === cur; })[0];
      const held = publishedFor(cur);
      note(curCert && inWindow && held &&
           normal(inWindow.serialHex) === normal(curCert.serialHex) &&
           normal(held.serialHex) === normal(curCert.serialHex) &&
           !!revocation.isRevoked(scope, 'jose', held.serialHex) &&
           retired && retired.role === 'retired' &&
           keysNow().kid !== cur && nxt && keysNow().kid !== nxt.kid,
           label + ' the retired key goes on publishing the certificate ' +
           'that was revoked, never a fresh one (' +
           (nextFirst ? 'next revoked first' : 'current revoked first') +
           ')',
           JSON.stringify({ revoked: curCert && curCert.serialHex,
                            inWindow: inWindow && inWindow.serialHex,
                            published: held && held.serialHex,
                            role: retired && retired.role }));
    };
    await bothRevoked('K9.', false);
    await bothRevoked('K10.', true);

    // --- K11. a next-key mint is agreed before it is used -----------------
    // In a request worker the keystore has a proposer (the front process),
    // and the mint must ask it: installing first and publishing after is
    // the race two workers lost (#1392's review). A proposal the front
    // refuses installs nothing of this process's own, and certifies none
    // of it. And the revoked next key and its replacement are ONE
    // generation: no proposal ever offers the unit with no next key.
    const ks = require(ROOT + '/common/keystore');
    const proposals = [];
    let refuse = false;
    const nextIn = function (blob) {
      return ((blob && blob.generations && blob.generations.standby) || [])
        .filter(function (one) {
          return one.unit === 'jose:RS256' && one.role === 'next';
        }).map(function (one) {
          return one.kid;
        });
    };
    ks.setKeyProposer(function (realmId, blob) {
      proposals.push(nextIn(blob));
      const held = ks.sharedBlobFor(realmId);
      return Promise.resolve(refuse ? { won: false, blob: held }
                                    : { won: true, blob: blob });
    });
    try {
      const k11Next = nextOf('jose:RS256');
      const k11Gen = Number(keysNow().generations &&
                            keysNow().generations.generation) || 0;
      const replacedNow = await helpers.replaceNextGenerations(REALM, {
        units: ['jose:RS256'] });
      const k11After = nextOf('jose:RS256');
      note(replacedNow.ok && proposals.length >= 1 &&
           replacedNow.generation === k11Gen + 1 &&
           proposals.every(function (kids) {
             return kids.length === 1 && kids[0] !== (k11Next && k11Next.kid);
           }) && k11After && k11Next && k11After.kid !== k11Next.kid &&
           proposals[proposals.length - 1][0] === k11After.kid,
           'K11. replacing a next key is offered to the front process, ' +
           'and the offer drops the old next key and adds its replacement ' +
           'in one generation',
           JSON.stringify({ proposals: proposals, from: k11Gen,
                            to: replacedNow.generation,
                            was: k11Next && k11Next.kid,
                            now: k11After && k11After.kid }));
      refuse = true;
      proposals.length = 0;
      const k11Held = nextOf('jose:RS256');
      const refused = await helpers.replaceNextGenerations(REALM, {
        units: ['jose:RS256'] });
      await settled();
      const offeredKids = [].concat.apply([], proposals);
      note(!refused.ok && proposals.length === 3 &&
           nextOf('jose:RS256') && k11Held &&
           nextOf('jose:RS256').kid === k11Held.kid &&
           offeredKids.every(function (kid) {
             return !pki.certificateFor(scope, 'jose', 'RS256', kid);
           }),
           'K11a. a mint the front process refuses is asked again twice, ' +
           'installs nothing, and none of its keys is certified',
           JSON.stringify({ proposals: proposals, refused: refused }));
    } finally {
      ks.setKeyProposer(null);
    }

    // --- K12. a promotion is agreed too, and a lost one is built again ---
    // In a request worker, a promotion installed here and then published
    // could reach the front process after another worker's mint had taken
    // the same generation there; the front refused it as a roll-back and
    // the run still said `rotated` (#1392's review). Offered first, a
    // promotion that lost to a rival is built again on the rival's set, and
    // `rotated` is said only of the one that was taken.
    const k12Next = nextOf('jose:RS256');
    // The next key a promotion offered now would make current.
    let promoting = k12Next;
    const promotions = [];
    let rivals = 0;
    let refuseEvery = false;
    const isPromotion = function (blob) {
      return !!promoting && blob && blob.certB64 === promoting.certB64 &&
             nextIn(blob).length === 0;
    };
    ks.setKeyProposer(function (realmId, blob) {
      if (!isPromotion(blob)) {
        return Promise.resolve({ won: true, blob: blob });
      }
      const at = Number(blob.generations.generation);
      promotions.push(at);
      if (refuseEvery || rivals === 0) {
        // ANOTHER WORKER'S MINT, TAKEN FIRST AT THE SAME GENERATION: the
        // set as held, one generation on, without this promotion.
        rivals += 1;
        const held = ks.sharedBlobFor(realmId);
        return Promise.resolve({ won: false, blob: Object.assign({}, held, {
          generations: Object.assign({}, held.generations, {
            generation: at }) }) });
      }
      return Promise.resolve({ won: true, blob: blob });
    });
    try {
      const k12From = keysNow().kid;
      const promoted = await helpers.promoteGenerations(REALM, {
        units: ['jose:RS256'], graceMs: DAY });
      await settled();
      note(promoted.ok && promotions.length === 2 &&
           promotions[1] === promotions[0] + 1 && k12Next &&
           promoted.rotated.length === 1 &&
           promoted.rotated[0].from === k12From &&
           promoted.rotated[0].to === k12Next.kid &&
           keysNow().kid === k12Next.kid,
           'K12. a promotion is offered to the front process, and one that ' +
           'lost to another worker\'s mint is built again on that set and ' +
           'offered at the next generation',
           JSON.stringify({ promotions: promotions, promoted: promoted,
                            now: keysNow().kid,
                            next: k12Next && k12Next.kid }));
      // EVERY OFFER LOST: nothing is installed, nothing is said to have
      // rotated, and the run that asked is refused rather than audited.
      for (let w = 0; w < 200 && !nextOf('jose:RS256'); w++) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
      promoting = nextOf('jose:RS256');
      const k12aFrom = keysNow().kid;
      refuseEvery = true;
      promotions.length = 0;
      const refusedPromotion = await helpers.promoteGenerations(REALM, {
        units: ['jose:RS256'], graceMs: DAY });
      // The run's reason is in its audit summary: no row says `(K12a)`.
      const rotateRows = function () {
        return audit.list().filter(function (row) {
          return row.action === 'keys.rotate' &&
                 /\(K12a\)/.test(String(row.summary || ''));
        }).length;
      };
      let threw = null;
      try {
        await own.rotate(REALM, { units: ['jose:RS256'], reason: 'K12a' });
      } catch (e) {
        threw = e;
      }
      note(promoting && !refusedPromotion.ok && promotions.length >= 3 &&
           refusedPromotion.rotated.length === 0 &&
           keysNow().kid === k12aFrom && !!threw &&
           rotateRows() === 0,
           'K12a. a promotion that loses every offer installs nothing, ' +
           'says nothing rotated, and the run is refused, not audited',
           JSON.stringify({ promotions: promotions,
                            refused: refusedPromotion,
                            now: keysNow().kid, from: k12aFrom,
                            threw: threw && threw.message }));
    } finally {
      ks.setKeyProposer(null);
    }

    // --- K12b–K12c. the other two generations a run writes, the same way -
    // Dropping a pinned unit's next key and rotating the request-decryption
    // keys are offered first too, and each that lost to a rival is built
    // again on the rival's set and taken at the next generation.
    const rivalFirst = function (matches) {
      const seen = [];
      ks.setKeyProposer(function (realmId, blob) {
        if (!matches(blob)) {
          return Promise.resolve({ won: true, blob: blob });
        }
        const at = Number(blob.generations.generation);
        seen.push(at);
        if (seen.length > 1) {
          return Promise.resolve({ won: true, blob: blob });
        }
        const held = ks.sharedBlobFor(realmId);
        return Promise.resolve({ won: false, blob: Object.assign({}, held, {
          generations: Object.assign({}, held.generations, {
            generation: at }) }) });
      });
      return seen;
    };
    try {
      for (let w = 0; w < 200 && !nextOf('jose:RS256'); w++) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
      const k12bNext = nextOf('jose:RS256');
      const drops = rivalFirst(function (blob) {
        return nextIn(blob).length === 0;
      });
      const dropped = await helpers.dropNextGenerations(REALM, {
        units: ['jose:RS256'] });
      note(k12bNext && dropped.ok && drops.length === 2 &&
           drops[1] === drops[0] + 1 &&
           dropped.dropped.indexOf('jose:RS256') >= 0 &&
           !nextOf('jose:RS256'),
           'K12b. dropping a next key is offered to the front process, ' +
           'and one that lost to a rival is built again and taken',
           JSON.stringify({ offers: drops, dropped: dropped }));
      const roBefore = helpers.requestObjectKeysFor(keysNow()).rsa
        .publicJwk.kid;
      const retiredEncCount = function (blob) {
        return ((blob && blob.generations &&
                 blob.generations.retiredEnc) || []).length;
      };
      const encBefore = retiredEncCount(ks.sharedBlobFor(REALM));
      const encOffers = rivalFirst(function (blob) {
        return retiredEncCount(blob) > encBefore;
      });
      const encDone = await helpers.rotateEncryptionKeys(REALM, ['ro'],
                                                         DAY, 'K12c');
      const roAfter = helpers.requestObjectKeysFor(keysNow()).rsa
        .publicJwk.kid;
      note(encDone.ok && encOffers.length === 2 &&
           encOffers[1] === encOffers[0] + 1 &&
           encDone.rotated.length === 1 &&
           encDone.rotated[0].from === roBefore &&
           encDone.rotated[0].to === roAfter && roAfter !== roBefore,
           'K12c. rotating the request-decryption keys is offered to the ' +
           'front process, and one that lost to a rival is built again ' +
           'and taken',
           JSON.stringify({ offers: encOffers, done: encDone,
                            before: roBefore, after: roAfter }));
    } finally {
      ks.setKeyProposer(null);
    }

    // --- K12d–K12e. the retirement and the refresh-token key rotation ----
    // The same race for the last two writers of a generation: each is
    // offered, and one that lost to a rival is built again on the rival's
    // set and taken; only what was taken is reported.
    try {
      const retiredIn = function (blob) {
        return ((blob && blob.generations && blob.generations.standby) || [])
          .filter(function (one) {
            return one.role === 'retired';
          }).length;
      };
      const retiredBefore = retiredIn(ks.sharedBlobFor(REALM));
      const retires = rivalFirst(function (blob) {
        return retiredIn(blob) < retiredBefore;
      });
      const retiredNow = await helpers.retireExpiredGenerations(REALM,
        Date.now() + 400 * DAY);
      const stillHeld = helpers.standbyOf(keysNow()).map(function (one) {
        return one.kid;
      });
      note(retiredBefore > 0 && retiredNow.ok && retires.length === 2 &&
           retires[1] === retires[0] + 1 && retiredNow.dropped.length > 0 &&
           retiredNow.dropped.every(function (one) {
             return stillHeld.indexOf(one.kid) < 0;
           }),
           'K12d. a retirement is offered to the front process, and one ' +
           'that lost to a rival is worked out again and taken',
           JSON.stringify({ before: retiredBefore, offers: retires,
                            dropped: retiredNow.dropped.length,
                            ok: retiredNow.ok, why: retiredNow.why }));
      const refreshRetired = function (blob) {
        return ((blob && blob.generations &&
                 blob.generations.retiredRefresh) || []).length;
      };
      const refreshBefore = refreshRetired(ks.sharedBlobFor(REALM));
      const refreshKidBefore = helpers.refreshTokenKeysFor(keysNow())
        .secretKid;
      const refreshes = rivalFirst(function (blob) {
        return refreshRetired(blob) > refreshBefore;
      });
      const turned = await helpers.rotateRefreshTokenKeys(REALM, DAY,
                                                          'K12e');
      const refreshKidAfter = helpers.refreshTokenKeysFor(keysNow())
        .secretKid;
      note(turned.ok && !turned.skipped && refreshes.length === 2 &&
           refreshes[1] === refreshes[0] + 1 &&
           turned.from === refreshKidBefore &&
           turned.to === refreshKidAfter &&
           refreshKidAfter !== refreshKidBefore,
           'K12e. a refresh-token key rotation is offered to the front ' +
           'process, and one that lost to a rival is built again and taken',
           JSON.stringify({ offers: refreshes, turned: turned,
                            before: refreshKidBefore,
                            after: refreshKidAfter }));
    } finally {
      ks.setKeyProposer(null);
    }

    // --- K13–K17. rcbj's D4: what a revoked signer's REASON decides -------
    // keyCompromise withdraws the key at once, revokes the tokens it signed,
    // ends their sessions and tells RISC; any other reason lets the key
    // verify on for at most signing.revokedKeyGraceLimitHours, and ends them
    // then. A unit that signs only credentials is left alone (#1392).
    const stats = require(ROOT + '/common/admin_stats');
    const risc = [];
    const d4 = new Cls(Object.assign(Cls.defaultDeps(), {
      ssf: function () {
        return {
          signingKeyRotated: function () {
            return Promise.resolve({ sent: 0 });
          },
          riscAction: function (op, body) {
            risc.push({ op: op, type: body && body.type,
                        account: body && body.account_id });
            return Promise.resolve({ ok: true });
          }
        };
      }
    }));
    // The CAEP transmitter is the session observer; this one stands in for
    // it and records every session-revoked it would have sent.
    const caep = [];
    authn.setSessionObserver(function (notice) {
      if (notice && notice.kind === 'revoked' && notice.session) {
        caep.push(notice.session.id);
      }
    });
    const d4Res = function () {
      const res = { set: function () { return res; },
                    append: function () { return res; },
                    status: function () { return res; },
                    type: function () { return res; },
                    send: function () { return res; },
                    cookie: function () { return res; },
                    req: null };
      return res;
    };
    let d4Seq = 0;
    const sessionWithTokens = function (username) {
      d4Seq++;
      const session = authn.startSession(d4Res(), username, ['pwd'], '1',
        'OIDC', { key: 'k13-' + d4Seq + '-' + Date.now(), cookie: false });
      const nowS = Math.floor(Date.now() / 1000);
      const jti = function (kind) {
        return 'k13-' + kind + '-' + d4Seq + '-' +
               require('crypto').randomBytes(6).toString('hex');
      };
      const rt = { jti: jti('rt'), typ: 'Refresh', sub: username,
                   client_id: 'k13-client', iat: nowS,
                   exp: nowS + 30 * 86400 };
      const at = { jti: jti('at'), typ: 'Bearer', sub: username,
                   client_id: 'k13-client', iat: nowS, exp: nowS + 3600 };
      helpers.signJwt(rt, { kind: 'refresh_token',
                            sessionId: session && session.id });
      helpers.signJwt(at, { kind: 'access_token',
                            sessionId: session && session.id });
      return { session: session, rt: rt.jti, at: at.jti };
    };
    const publishedKid = function (kid) {
      return helpers.ownRsaCertificates('jose').some(function (one) {
        return one.kid === kid;
      });
    };
    const heldStandby = function (kid) {
      return helpers.standbyOf(keysNow(), 'jose:RS256').filter(
        function (one) { return one.kid === kid; })[0];
    };
    const waitForNext = async function () {
      for (let w = 0; w < 200 && !nextOf('jose:RS256'); w++) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    };

    // K13. keyCompromise of the live signer.
    await waitForNext();
    const k13Kid = keysNow().kid;
    const k13 = sessionWithTokens('k13-alice');
    const k13Other = sessionWithTokens('k13-bob');
    const k13Recorded = stats.recordsSignedBy(k13Kid).map(function (r) {
      return r.jti;
    });
    note(k13Recorded.indexOf(k13.rt) >= 0 &&
         k13Recorded.indexOf(k13.at) >= 0,
         'K13a. the token register records the key id each token was ' +
         'signed with (no token is kept)',
         JSON.stringify({ kid: k13Kid, found: k13Recorded.length }));
    const k13Cert = await certOf(k13Kid);
    const k13Revoke = await pkiAdmin.pkiAction({
      action: 'revoke-certificate', scope: scope, ca: 'jose',
      serialHex: k13Cert && k13Cert.serialHex, reason: 'keyCompromise' });
    const k13Run = await runOf(k13Revoke);
    note(k13Run && k13Run.params &&
         k13Run.params.crlReason === 'keyCompromise' &&
         /keyCompromise/.test(String(k13Revoke && k13Revoke.why)),
         'K13b. the console\'s revoke queues the rotation with the CRL ' +
         'reason, and says the key is withdrawn at once',
         JSON.stringify({ params: k13Run && k13Run.params,
                          why: String(k13Revoke && k13Revoke.why)
                            .slice(0, 300) }));
    const caepBefore = caep.length;
    const k13Done = await d4.rotateForRevokedKey(REALM,
      (k13Run && k13Run.params) || { units: ['jose:RS256'], kid: k13Kid,
                                     crlReason: 'keyCompromise' },
      { requestedBy: 'K13', trigger: 'manual' });
    note(keysNow().kid !== k13Kid && !publishedKid(k13Kid) &&
         !heldStandby(k13Kid),
         'K13c. a key revoked for keyCompromise stops signing and leaves ' +
         'the JWKS and the verification keys at once',
         JSON.stringify({ current: keysNow().kid, kid: k13Kid,
                          published: publishedKid(k13Kid) }));
    note(stats.isRevoked(k13.rt) && stats.isRevoked(k13.at),
         'K13d. its refresh token and access token are refused ' +
         '(introspection and UserInfo read the same revocation set)',
         JSON.stringify({ rt: stats.isRevoked(k13.rt),
                          at: stats.isRevoked(k13.at) }));
    note(k13.session && !authn.sessionById(k13.session.id) &&
         k13Other.session && !authn.sessionById(k13Other.session.id),
         'K13e. every session holding a token it signed is ended',
         JSON.stringify(k13Done && k13Done.withdrawn));
    note(caep.slice(caepBefore).indexOf(k13.session && k13.session.id) >= 0 &&
         risc.some(function (one) {
           return one.op === 'emit' && one.type === 'sessions-revoked' &&
                  one.account === 'k13-alice';
         }),
         'K13f. Shared Signals go out at once: a CAEP session-revoked per ' +
         'session and a RISC sessions-revoked per account',
         JSON.stringify({ caep: caep.slice(caepBefore), risc: risc }));

    // K14. any other reason: the key verifies on, up to the hard limit.
    config.setOverride('signing.retiredKeyGraceDays', 30);
    await waitForNext();
    const k14Kid = keysNow().kid;
    const k14 = sessionWithTokens('k14-carol');
    const k14Cert = await certOf(k14Kid);
    const k14Revoke = await pkiAdmin.pkiAction({
      action: 'revoke-certificate', scope: scope, ca: 'jose',
      serialHex: k14Cert && k14Cert.serialHex, reason: 'superseded' });
    const k14Run = await runOf(k14Revoke);
    const riscBefore14 = risc.length;
    await d4.rotateForRevokedKey(REALM,
      (k14Run && k14Run.params) || { units: ['jose:RS256'], kid: k14Kid,
                                     crlReason: 'superseded' },
      { requestedBy: 'K14', trigger: 'manual' });
    const k14Held = heldStandby(k14Kid);
    const limitMs = 24 * 3600000;
    note(keysNow().kid !== k14Kid && publishedKid(k14Kid) && k14Held &&
         k14Held.reason === 'revoked' &&
         Number(k14Held.retiredUntil) <= Date.now() + limitMs + 60000 &&
         !stats.isRevoked(k14.rt) && !!authn.sessionById(k14.session.id),
         'K14a. revoked for another reason, the key stops signing and ' +
         'stays published, capped at the hard limit (24 h) though the ' +
         'grace is 30 days, and its session and tokens keep working',
         JSON.stringify({ held: k14Held && { reason: k14Held.reason,
           inMs: Number(k14Held.retiredUntil) - Date.now() },
           published: publishedKid(k14Kid) }));
    const k14Early = await d4.retireDue(REALM, { nowMs: function () {
      return Date.now() + limitMs - 3600000;
    } });
    note(heldStandby(k14Kid) && !stats.isRevoked(k14.rt) &&
         !!authn.sessionById(k14.session.id),
         'K14b. before the limit the retirement leaves it alone',
         JSON.stringify(k14Early));
    const k14Late = await d4.retireDue(REALM, { nowMs: function () {
      return Date.now() + limitMs + 3600000;
    } });
    note(!heldStandby(k14Kid) && stats.isRevoked(k14.rt) &&
         stats.isRevoked(k14.at) && !authn.sessionById(k14.session.id) &&
         risc.length === riscBefore14,
         'K14c. past the limit the key is dropped, its tokens revoked and ' +
         'the sessions holding them ended (no RISC: not a compromise)',
         JSON.stringify(k14Late));
    config.clearOverride('signing.retiredKeyGraceDays');

    // K15. keyCompromise of a key already RETIRED and still verifying; the
    // withdrawal is offered to the store as a new generation, which is what
    // every other node adopts (K17 is that offer).
    await waitForNext();
    const k15Kid = keysNow().kid;
    const k15 = sessionWithTokens('k15-dave');
    await d4.rotate(REALM, { units: ['jose:RS256'], reason: 'K15' });
    const k15Before = heldStandby(k15Kid);
    const k15Cert = await certOf(k15Kid);
    const offers = [];
    ks.setKeyProposer(function (realmId, blob) {
      const entry = ((blob.generations && blob.generations.standby) || [])
        .filter(function (one) { return one.kid === k15Kid; })[0];
      offers.push({ generation: Number(blob.generations.generation),
                    until: entry ? Number(entry.retiredUntil) : null,
                    reason: entry ? entry.reason : null });
      return Promise.resolve({ won: true, blob: blob });
    });
    let k15Run = null;
    let k15Revoke = null;
    const genBefore = Number(keysNow().generations.generation) || 0;
    try {
      k15Revoke = await pkiAdmin.pkiAction({
        action: 'revoke-certificate', scope: scope, ca: 'jose',
        serialHex: k15Cert && k15Cert.serialHex, reason: 'keyCompromise' });
      k15Run = await runOf(k15Revoke);
      await d4.rotateForRevokedKey(REALM,
        (k15Run && k15Run.params) || { units: ['jose:RS256'], kid: k15Kid,
                                       crlReason: 'keyCompromise' },
        { requestedBy: 'K15', trigger: 'manual' });
    } finally {
      ks.setKeyProposer(null);
    }
    note(k15Before && k15Before.role === 'retired' && k15Run &&
         k15Run.params && k15Run.params.crlReason === 'keyCompromise' &&
         !publishedKid(k15Kid) && stats.isRevoked(k15.rt) &&
         !authn.sessionById(k15.session.id),
         'K15. a RETIRED key revoked for keyCompromise is withdrawn at ' +
         'once too: its grace ends, its tokens are refused and their ' +
         'sessions ended',
         JSON.stringify({ before: k15Before && k15Before.role,
                          run: k15Run && k15Run.params,
                          why: String(k15Revoke && k15Revoke.why)
                            .slice(0, 200) }));
    const ended15 = offers.filter(function (one) {
      return one.reason === 'compromised' && one.until !== null &&
             one.until <= Date.now();
    })[0];
    note(ended15 && ended15.generation === genBefore + 1,
         'K17. the withdrawal is a new generation offered to the store, ' +
         'so every node adopts it (the session ends and the revocations ' +
         'are rows of the shared store)',
         JSON.stringify({ offers: offers, genBefore: genBefore }));

    // K16. verifiable credentials are out of scope: a unit that signs only
    // credentials keeps its whole grace, and nothing is withdrawn.
    // ES512: P-384 also signs the signed metadata and WS-Trust's JWTs by
    // default, so a P-384 key is a token signer and is withdrawn.
    config.setOverride('oid4vci.credentialSigningAlgorithm', 'ES512');
    // The P-521 key is made the first time something signs with it.
    helpers.signJwt({ jti: 'k16-make', typ: 'vc', iat: 0, exp: 1 }, null,
                    { algorithm: 'ES512' });
    let d4VcUnit = '';
    for (let w = 0; w < 200 && !d4VcUnit; w++) {
      d4VcUnit = d4.credentialUnit(keysNow());
      if (!helpers.signingUnitsOf(keysNow()).some(function (u) {
        return u.unit === d4VcUnit;
      })) {
        d4VcUnit = '';
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    }
    const d4VcRow = helpers.signingUnitsOf(keysNow()).filter(function (u) {
      return u.unit === d4VcUnit;
    })[0];
    if (d4VcRow) {
      for (let w = 0; w < 200 && !helpers.standbyOf(keysNow(), d4VcUnit)
        .some(function (one) { return one.role === 'next'; }); w++) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
    }
    const d4VcKid = d4VcRow ? d4VcRow.kid : '';

    const caepBefore16 = caep.length;
    const d4VcDone = d4VcRow ? await d4.rotateForRevokedKey(REALM,
      { units: [d4VcUnit], kid: d4VcKid, crlReason: 'keyCompromise',
        reason: 'revoked' }, { requestedBy: 'K16', trigger: 'manual' })
      : null;
    const d4VcHeld = helpers.standbyOf(keysNow(), d4VcUnit).filter(
      function (one) { return one.kid === d4VcKid; })[0];
    note(d4VcRow && d4.signsCredentials(d4VcUnit, keysNow()) && d4VcHeld &&
         d4VcHeld.reason === 'revoked' &&
         Number(d4VcHeld.retiredUntil) > Date.now() + DAY &&
         !(d4VcDone && d4VcDone.withdrawn) && caep.length === caepBefore16,
         'K16. a key that signs only verifiable credentials, revoked for ' +
         'keyCompromise, keeps its grace and ends nothing (out of scope)',
         JSON.stringify({ unit: d4VcUnit, row: !!d4VcRow,
           next: helpers.standbyOf(keysNow(), d4VcUnit).map(function (o) {
             return o.role;
           }), done: d4VcDone, held: d4VcHeld && {
           reason: d4VcHeld.reason,
           inMs: Number(d4VcHeld.retiredUntil) - Date.now() } }));
    config.clearOverride('oid4vci.credentialSigningAlgorithm');

    // --- K18–K21. rcbj's decision on #2750: a CLEAN next key is promoted;
    // a compromised one is replaced too; one compromise is one rotation --
    const nextsOf = function () {
      return helpers.standbyOf(keysNow(), 'jose:RS256').filter(
        function (one) { return one.role === 'next'; });
    };
    const onCrl = function (cert) {
      const r = cert && revocation.isRevoked(scope, 'jose', cert.serialHex);
      return r ? String(r.reason || '') : '';
    };
    // K18. the current key alone: the published next key signs, and a
    // fresh next key is published.
    await waitForNext();
    const k18Cur = keysNow().kid;
    const k18Next = nextOf('jose:RS256').kid;
    const k18CurCert = await certOf(k18Cur);
    revocation.revoke(scope, 'jose', { serialHex: k18CurCert.serialHex,
                                       reason: 'keyCompromise' });
    await d4.rotateForRevokedKey(REALM, { units: ['jose:RS256'],
      kid: k18Cur, crlReason: 'keyCompromise', reason: 'revoked' },
    { requestedBy: 'K18', trigger: 'K18' });
    const k18Nexts = nextsOf();
    note(keysNow().kid === k18Next && k18Nexts.length === 1 &&
         k18Nexts[0].kid !== k18Next && k18Nexts[0].kid !== k18Cur &&
         !publishedKid(k18Cur) && onCrl(k18CurCert) === 'keyCompromise',
         'K18. a compromised current key: the clean published next key ' +
         'signs, a fresh next key is published, and the old key is gone ' +
         'and on the CRL',
         JSON.stringify({ cur: keysNow().kid, wasNext: k18Next,
                          nexts: k18Nexts.map(function (o) {
                            return o.kid; }) }));

    // K19. the current key with a compromised next: both are replaced and
    // both are on the CRL.
    await waitForNext();
    const k19Cur = keysNow().kid;
    const k19Next = nextOf('jose:RS256').kid;
    const k19CurCert = await certOf(k19Cur);
    const k19NextCert = await certOf(k19Next);
    revocation.revoke(scope, 'jose', { serialHex: k19NextCert.serialHex,
                                       reason: 'keyCompromise' });
    revocation.revoke(scope, 'jose', { serialHex: k19CurCert.serialHex,
                                       reason: 'keyCompromise' });
    await d4.rotateForRevokedKey(REALM, { units: ['jose:RS256'],
      kid: k19Cur, crlReason: 'keyCompromise', reason: 'revoked' },
    { requestedBy: 'K19', trigger: 'K19' });
    const k19Nexts = nextsOf();
    const k19Old = [k19Cur, k19Next];
    note(k19Old.indexOf(keysNow().kid) < 0 && k19Nexts.length === 1 &&
         k19Old.indexOf(k19Nexts[0].kid) < 0 &&
         !publishedKid(k19Cur) && !publishedKid(k19Next) &&
         !helpers.standbyOf(keysNow(), 'jose:RS256').some(function (one) {
           return k19Old.indexOf(one.kid) >= 0;
         }) && onCrl(k19CurCert) === 'keyCompromise' &&
         onCrl(k19NextCert) === 'keyCompromise',
         'K19. a compromised current key with a compromised next key: a ' +
         'new current and a new next, neither old key published, both ' +
         'serials on the CRL',
         JSON.stringify({ cur: keysNow().kid, old: k19Old,
                          nexts: k19Nexts.map(function (o) {
                            return o.kid; }),
                          crl: [onCrl(k19CurCert), onCrl(k19NextCert)] }));

    // K20. the next key alone: replaced, and the current key untouched.
    await waitForNext();
    const k20Cur = keysNow().kid;
    const k20Next = nextOf('jose:RS256').kid;
    const k20NextCert = await certOf(k20Next);
    revocation.revoke(scope, 'jose', { serialHex: k20NextCert.serialHex,
                                       reason: 'keyCompromise' });
    await d4.rotateForRevokedKey(REALM, { units: ['jose:RS256'],
      kid: k20Next, crlReason: 'keyCompromise', reason: 'revoked' },
    { requestedBy: 'K20', trigger: 'K20' });
    const k20Nexts = nextsOf();
    note(keysNow().kid === k20Cur && k20Nexts.length === 1 &&
         k20Nexts[0].kid !== k20Next && !publishedKid(k20Next) &&
         onCrl(k20NextCert) === 'keyCompromise',
         'K20. a compromised next key alone is replaced and on the CRL; ' +
         'the current key still signs',
         JSON.stringify({ cur: keysNow().kid, wasCur: k20Cur,
                          nexts: k20Nexts.map(function (o) {
                            return o.kid; }) }));

    // K21. the same compromise processed twice at once (two nodes, or a
    // run and its repeat): ONE new current key and ONE new next key.
    await waitForNext();
    const k21Cur = keysNow().kid;
    const k21Next = nextOf('jose:RS256').kid;
    const k21CurCert = await certOf(k21Cur);
    revocation.revoke(scope, 'jose', { serialHex: k21CurCert.serialHex,
                                       reason: 'keyCompromise' });
    const k21Params = { units: ['jose:RS256'], kid: k21Cur,
                        crlReason: 'keyCompromise', reason: 'revoked' };
    const k21Both = await Promise.all([
      d4.rotateForRevokedKey(REALM, k21Params,
                             { requestedBy: 'K21', trigger: 'K21' }),
      d4.rotateForRevokedKey(REALM, k21Params,
                             { requestedBy: 'K21', trigger: 'K21' })]);
    const k21Rotations = k21Both.reduce(function (n, one) {
      return n + ((one && one.rotated) || []).filter(function (r) {
        return r.unit === 'jose:RS256';
      }).length;
    }, 0);
    const k21Nexts = nextsOf();
    note(k21Rotations === 1 && keysNow().kid === k21Next &&
         k21Nexts.length === 1 && k21Nexts[0].kid !== k21Next,
         'K21. two runs of the same compromise at once rotate once: the ' +
         'published next key signs and one fresh next key follows it',
         JSON.stringify({ rotations: k21Rotations, cur: keysNow().kid,
                          wasNext: k21Next, nexts: k21Nexts.map(
                            function (o) { return o.kid; }) }));
    // K21b. and with a compromised next key, the second run does not
    // replace the fresh next key the first one published.
    await waitForNext();
    const k21bCur = keysNow().kid;
    const k21bNext = nextOf('jose:RS256').kid;
    const k21bCurCert = await certOf(k21bCur);
    const k21bNextCert = await certOf(k21bNext);
    revocation.revoke(scope, 'jose', { serialHex: k21bNextCert.serialHex,
                                       reason: 'keyCompromise' });
    revocation.revoke(scope, 'jose', { serialHex: k21bCurCert.serialHex,
                                       reason: 'keyCompromise' });
    const k21bParams = { units: ['jose:RS256'], kid: k21bCur,
                         crlReason: 'keyCompromise', reason: 'revoked' };
    await Promise.all([
      d4.rotateForRevokedKey(REALM, k21bParams,
                             { requestedBy: 'K21b', trigger: 'K21b' }),
      d4.rotateForRevokedKey(REALM, k21bParams,
                             { requestedBy: 'K21b', trigger: 'K21b' })]);
    const k21bReplaced = audit.list().filter(function (row) {
      return row.action === 'keys.next-replaced' && row.detail &&
             row.detail.trigger === 'K21b' &&
             (row.detail.replaced || []).length > 0;
    }).length;
    const k21bNexts = nextsOf();
    note(k21bReplaced === 1 && k21bNexts.length === 1 &&
         [k21bCur, k21bNext].indexOf(keysNow().kid) < 0 &&
         [k21bCur, k21bNext].indexOf(k21bNexts[0].kid) < 0,
         'K21b. two runs of a compromise whose next key is compromised ' +
         'too replace that next key once, not the fresh one',
         JSON.stringify({ replaced: k21bReplaced, cur: keysNow().kid,
                          nexts: k21bNexts.map(function (o) {
                            return o.kid; }) }));

    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'signing-rotation-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', SR_ROOT: ROOT, SR_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'signing_rotation',
  describe: 'signing key rotation on the scheduler (#42 P3): the two jobs, ' +
            'off in development, the schedule, the grace (clients and ' +
            'credentials included), the credential signer\'s interval, the ' +
            'refresh-token keys, retirement with its certificates ' +
            'superseded, and the audit and Shared Signals record',
  run: run
};
