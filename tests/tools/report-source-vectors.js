// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: report-source-vectors.js
//
// ---------------------------------------------------------------------------
// THE ROWS OF THE REPORTS' SOURCES (#444, `rust/crates/sts-report`): people's
// entries and what `report/sources.ts` made of each, as `users` and as
// `credentialHolders`; audit events as `authActivity` and
// `passkeyCeremonies`; stored days as `passkeyHistory`; the steps after a
// sign-in as `postLoginProgress`; which filters an
// index answers; and, for the console's passkey report, what one person's
// keys count for, the sums and the tables (`common/passkey_report.ts`).
//
// Part of `report-node.json`: `report-vectors.js` asks for it. Every
// credential below is made up and holds no key.
// ---------------------------------------------------------------------------

const path = require('path');

const log = require('bunyan').createLogger({ name: 'report-source-vectors',
  level: process.env.STS_LOG_LEVEL || 'info' });

const PEOPLE_DN = 'ou=users,dc=example,dc=com';

/**
 * Passkeys as they are stored, by a name.
 *
 * @returns {Record<string, any>} the keys
 */
function passkeys() {
  log.debug("Entering passkeys().");
  const key = function (id, alg, cose, more) {
    log.debug("Entering key().");
    log.debug("Leaving key().");
    return Object.assign({ credentialId: id, publicKeyJwk: { kty: 'EC' },
      algorithm: alg, coseAlg: cose }, more);
  };
  const leaf = function (algorithm, pq) {
    log.debug("Entering leaf().");
    log.debug("Leaving leaf().");
    return { certificates: [{ algorithm: algorithm, postQuantum: pq }] };
  };
  const out = {
    plain: key('c1', 'ES256', -7, { enrolledAt: 1000, lastUsedAt: 5000 }),
    old: key('c2', 'ES256', -7, { lane: 'classical', role: 'mfa',
      aaguid: 'CB69481E-8FF7-4039-93EC-0A2729A154A8' }),
    pq: key('c3', 'ML-DSA-65', -49, { lane: 'pqc', enrolledAt: 2000,
      aaguid: '00000000-0000-0000-0000-000000000000',
      attestation: { algorithms: leaf('ML-DSA-65', true) } }),
    hybrid: key('c4', 'ML-DSA-44-ES256', -54, {
      aaguid: '11111111-2222-3333-4444-555555555555',
      provider: 'A | model', providerSource: 'mds',
      attestation: { model: 'other',
        algorithms: leaf('ML-DSA-44-ES256', true) } }),
    unnamed: { credentialId: 'c5', publicKeyJwk: { kty: 'EC', crv: 'P-256',
      alg: 'ES256' }, attestation: { algorithms: {
        certificates: [{ algorithm: 'unreadable' }],
        members: [{ certificates: [] }, leaf('sha256|RSA', false)] } } },
    anchored: key('c6', 'RS256', -257, { attestation: { model: 'Token 5',
      algorithms: { certificates: [],
        anchor: { algorithm: 'ES384', postQuantum: false } } },
      aaguid: 'cb69481e8ff7403993ec0a2729a154a8' }),
    unread: key('c7', 'EdDSA', -8, { attestation: { algorithms: {
      anchor: { algorithm: 'unreadable' } } } }),
    noKey: { credentialId: 'c8' },
    noId: { publicKeyJwk: { kty: 'EC' } }
  };
  log.debug("Leaving passkeys().");
  return out;
}

/**
 * The people, as entries: a DN and attributes in the directory's case.
 *
 * @param {Record<string, any>} keys - `passkeys()`
 * @returns {any[]} the entries
 */
function people(keys) {
  log.debug("Entering people().");
  const all = function (names) {
    log.debug("Entering all().");
    log.debug("Leaving all().");
    return names.map(function (name) {
      return JSON.stringify(keys[name]);
    });
  };
  const text = function (list) {
    log.debug("Entering text().");
    log.debug("Leaving text().");
    return list.map(function (one) {
      return typeof one === 'string' ? one : JSON.stringify(one);
    });
  };
  const id = '11111111-1111-4111-8111-00000000000';
  const each = [
    { stsWebauthnCredential: all(['plain', 'pq', 'old', 'noKey']),
      stsTotpCredential: text([{ algorithm: 'SHA1', digits: 6,
        enrolledAt: 1500, lastUsedAt: 7000 }]),
      userPassword: ['$scrypt$16384$8$1$c2FsdA==$aGFzaA=='],
      pwdChangedTime: ['20261020100000Z'],
      stsBackupCodes: text([{ codes: [
        { hash: '$scrypt$1' }, { hash: '$scrypt$2', usedAt: 8000 }],
        total: 2, remaining: 1, generatedAt: 4000, lastUsedAt: 8000 }]),
      authnMethod: ['pwd', 'hwk', 'otp'],
      mfaLastAuthTime: ['2026-10-20T10:00:00.000Z'],
      createTimestamp: ['20260901120000Z'],
      modifyTimestamp: ['20261001120000Z'],
      displayName: ['Ann, "A" Å'], mail: ['ann@example.com', 'b@c.example'] },
    { pwdAccountLockedTime: ['20261001120000Z'],
      stsMailFactor: text([{ enrolledAt: 100 }]),
      userPassword: ['{SSHA}abc', 'plain', '$odd', '$a b$c'],
      stsBackupCodes: text([{ vault: 'x', remaining: 7, generatedAt: 5 },
        { codes: [{ hash: 'h' }, null, { hash: 'i' }] }, { remaining: '3' }]),
      stsKrb5Keys: text([{ kvno: 3, enctype: 'aes256' }, 'not json', [1]]),
      createTimestamp: ['yesterday'] },
    { stsAcmeEabKey: text([{ kid: 'eab-1', profile: 'tls',
        createdAt: '2026-10-01T00:00:00.000Z' }]),
      stsScepChallenge: text([{ id: 'scep-1', profile: 'device',
        createdAt: '2026-10-02T00:00:00.000Z', usedAt: null },
        { id: 'scep-2', createdAt: 'x',
          usedAt: '2026-10-03T00:00:00.000Z' }]),
      stsEnrolledCertificate: text([{ serialHex: '0a1b', family: 'est',
        profile: 'tls-client', keyAlg: 'ML-DSA-65',
        issuedAt: '2026-10-03T00:00:00.000Z' }]),
      stsAssertionKeyPair: text([
        { id: 'k1', source: 'uploaded', notAfter: '2099-01-01T00:00:00Z' },
        { id: 'k2', notAfter: '2099-01-01T00:00:00Z' },
        { id: 'k3', notAfter: '2099-01-01T00:00:00Z',
          withdrawnAt: '2026-10-01T00:00:00.000Z' }]),
      stsSamlAssertionKeyPair: text([
        { id: 's1', notAfter: '2099-01-01T00:00:00Z' }]) },
    { stsSelfIssuedSubject: text([
        { subject: 'did:web:a.example', provedAt: '2026-10-11T10:00:00.000Z',
          enrolledAt: '2026-10-10T10:00:00.000Z', proof: 'wallet',
          location: { kind: 'web' }, keyAlg: 'ES256' },
        { subject: 'did:web:b.example', proof: 'admin',
          enrolledAt: '2026-10-12T10:00:00.000Z',
          location: { kind: 'admin', value: '' } },
        { subject: 'did:web:c.example', proof: 'admin' }]) },
    { stsWebauthnCredential: ['', 'not json', '[]', 'null'],
      userPassword: [''], displayName: [''] }
  ];
  const out = each.map(function (attributes, i) {
    return { dn: 'uid=p' + i + ',' + PEOPLE_DN, attributes: Object.assign({
      uid: ['p' + i], cn: ['Person ' + i], objectClass: ['inetOrgPerson'],
      entryUUID: [id + i] }, attributes) };
  });
  log.debug("Leaving people().");
  return out;
}

/**
 * Audit events: sign-ins, passkey ceremonies in both shapes, and others.
 *
 * @returns {any[]} the events
 */
function events() {
  log.debug("Entering events().");
  const event = function (action, detail, more) {
    log.debug("Entering event().");
    log.debug("Leaving event().");
    return Object.assign({ at: 1790000000123, action: action,
      outcome: 'success', actor: 'ann', protocol: 'oidc', errorCode: '',
      detail: detail }, more);
  };
  const out = [
    event('authentication', { method: 'password', amr: 'pwd, otp',
      application: 'app', client_id: 'other' }),
    event('authentication', { amr: 'hwk', client_id: 'other' },
          { at: 1790000000 }),
    event('authentication.refused', null, { outcome: 'failure', at: null }),
    event('session.refuse', { method: '' }),
    event('session.start', { method: 'password' })
  ];
  ['webauthn.ceremony', 'webauthn.algorithm-mismatch',
   'webauthn.ceremony.refused', 'webauthn.registration',
   'webauthn.assertion'].forEach(function (action) {
    out.push(event(action, { ceremony: 'get', door: 'sign-in', lane: 'pqc',
      offered: 'ML-DSA-65, ES256 | both', algorithm: 'ML-DSA-65',
      durationMs: 1234, client: 'Chrome 140 | hybrid,largeBlob',
      authenticator: 'platform|internal,hybrid|none', role: 'mfa',
      used: 'ES256', held: 'ML-DSA-65' }));
    out.push(event(action, { ceremony: 'create', lane: 'classical',
      offered: 'ES256', algorithm: 'ES256', durationMs: '',
      attachment: 'cross-platform', transports: 'usb', attestation: 'packed',
      client: 'Firefox 150', capabilities: 'x',
      clientError: 'NotAllowedError' },
      { outcome: 'failure', errorCode: 'E-1' }));
    out.push(event(action, {}));
  });
  log.debug("Leaving events().");
  return out;
}

/**
 * Stored days of the passkey history, of this shape and of older ones.
 *
 * @returns {any[]} the days
 */
function days() {
  log.debug("Entering days().");
  const people = { total: 9, holding: 3, postQuantumOnly: 1,
    classicalOnly: 1, both: 1, none: 6, withPostQuantum: 2 };
  const out = [
    { day: '2026-10-01', countedAt: '2026-10-01T01:00:00.000Z',
      people: people, keys: { total: 4, postQuantum: 2, classical: 2,
        byLane: { classical: 2, primary: 1, pqc: 1 },
        byAlgorithm: [
          { algorithm: 'ES256', coseAlg: -7, lane: 'classical',
            postQuantum: false, count: 2 },
          { algorithm: 'ML-DSA-65', coseAlg: -49, lane: 'pqc',
            postQuantum: true, count: 2 }] },
      attestation: [{ algorithm: 'RSA', coseAlg: null, postQuantum: false,
        count: 1 }],
      profiles: [
        { name: 'staff', postQuantumRequired: 'required', counted: true,
          members: 5, complete: true, people: people,
          keys: { total: 4, postQuantum: 2, classical: 2 } },
        { name: 'late', postQuantumRequired: 'off', counted: false,
          why: 'x' }] },
    { day: '2026-10-02', people: { total: null, holding: 0,
      withPostQuantum: 0 }, keys: {} },
    { people: people }
  ];
  log.debug("Leaving days().");
  return out;
}

/**
 * Attribute-source definitions: whole ones, and what a row makes of members
 * of another kind or none.
 *
 * @returns {any[]} the definitions
 */
function attributeSources() {
  log.debug("Entering attributeSources().");
  const whole = { id: 'hr', dialect: 'postgres', host: 'db.example.net',
    port: 5432, database: 'people', user: 'reader', passwordProvider: 'none',
    table: 'hr.staff', keyColumn: 'login', keyAttribute: 'uid',
    columns: { cost: 'costCenter' }, refresh: ['sign-in', 'schedule'],
    onFailure: 'keep', enabled: true };
  const out = [whole,
    Object.assign({}, whole, { id: 'b2', dialect: 'mysql', refresh: [],
      onFailure: 'refuse', enabled: false }),
    { id: 7, refresh: 'once', enabled: 'true', table: null, database: 0 },
    { refresh: ['once', null, 5], enabled: 1, keyAttribute: ['a', 'b'] },
    {}];
  log.debug("Leaving attributeSources().");
  return out;
}

/**
 * What `GET /admin-api/passkey-report/evidence` sends for a key that has
 * evidence: the operation's own handler, over credentials made up here.
 *
 * @param {any} PasskeyReportApi - `mgmt-api/passkey_report_api.ts`'s class
 * @returns {any[]} the key's identifier, the evidence kept, and the answer
 */
function evidenceFiles(PasskeyReportApi) {
  log.debug("Entering evidenceFiles().");
  const kept = { version: 1, archived: 'b2JqZWN0', record: 'cmVjb3Jk',
                 at: '2026-12-01T00:00:00.000Z' };
  const out = ['c1', 'a_b-c.d', 'sl/ash+plus=='].map(function (id) {
    const api = new PasskeyReportApi(Object.assign(
      PasskeyReportApi.defaultDeps(), { loadCredentials: function () {
        return { keysOf: function () {
          return [{ credentialId: 'other' },
                  { credentialId: id, attestation: { evidence: kept } }];
        } };
      } }));
    const row = api.buildRoutes().filter(function (one) {
      return one.operationId === 'exportPasskeyAttestationEvidence';
    })[0];
    const sent = { status: 0, headers: {}, body: '' };
    const res = {
      status: function (code) {
        sent.status = code;
        return res;
      },
      set: function (name, value) {
        sent.headers[name.toLowerCase()] = value;
        return res;
      },
      send: function (body) {
        sent.body = body;
        return res;
      }
    };
    row.handler({ query: { username: 'p0', credentialId: id } }, res);
    return { credentialId: id, evidence: kept, answer: sent };
  });
  log.debug("Leaving evidenceFiles().");
  return out;
}

/**
 * What the passkey report makes of each person, of sums, and of tables.
 *
 * @param {any} PasskeyReport - the class
 * @param {any[]} entries - `people()`
 * @param {Record<string, any>} keys - `passkeys()`
 * @returns {any} the section
 */
function passkeyReport(PasskeyReport, entries, keys) {
  log.debug("Entering passkeyReport().");
  const report = new PasskeyReport(PasskeyReport.defaultDeps());
  const holders = entries.map(function (one) {
    return one.attributes.stsWebauthnCredential || [];
  }).concat(Object.keys(keys).map(function (name) {
    return [JSON.stringify(keys[name])];
  }), [['hybrid', 'pq'].map(function (name) {
    return JSON.stringify(keys[name]);
  })]);
  const facets = holders.map(function (values) {
    return { values: values, facets: report.facetsOfValues(values, 'x') };
  });
  const sum = { 'k|ES256|-7|classical': 2, 'k|ES256|-7|primary': 1 };
  const names = {};
  facets.forEach(function (one) {
    PasskeyReport.addCounts(sum, one.facets.counts, 1);
    PasskeyReport.addNames(names, one.facets.names);
  });
  const less = JSON.parse(JSON.stringify(sum));
  PasskeyReport.addCounts(less, facets[0].facets.counts, -1);
  const queries = [{}, { list: 'both' }, { list: 'nothing' },
    { list: 'algorithm', algorithm: 'ES256', lane: 'classical' },
    { list: 'algorithm', algorithm: ' ML-DSA-65 ', lane: 'x' },
    { list: 'model', aaguid: 'unreported' }, { list: 'none' },
    { list: 'model', aaguid: ' CB69481E-8ff7-4039-93ec-0a2729a154a8' },
    { page: '3', per: '7' }, { page: '-2', per: '0' }, { per: '9999' },
    { per: '2.7', page: 'x', from: 'uid=a' }, { per: '-4' }];
  const rows = facets.map(function (one, i) {
    return PasskeyReport.personRow({ id: 'p' + i, dn: 'uid=p' + i + ',"x"' },
                                   one.facets);
  });
  const out = {
    facets: facets, sum: sum, less: less, names: names,
    tables: [[sum, names, 20], [sum, {}, 1], [sum, names, null], [{}, {}, 0]]
      .map(function (one) {
        return { counts: one[0], names: one[1], people: one[2],
                 answer: report.tablesOf(one[0], one[1], one[2]) };
      }),
    lists: queries.map(function (query) {
      const want = PasskeyReport.listOf(query);
      return { query: query, want: want,
               matches: facets.map(function (one) {
                 return PasskeyReport.matches(want, one.facets);
               }) };
    }),
    rows: rows, csv: PasskeyReport.csvOf(rows)
  };
  log.debug("Leaving passkeyReport().");
  return out;
}

/**
 * Progress rows, and what the source makes of each at one instant.
 *
 * @param {any} sources - `report/sources`
 * @param {any} PostLogin - `common/post_login`'s class
 * @returns {any} the vectors
 */
function postLoginProgress(sources, PostLogin) {
  log.debug("Entering postLoginProgress().");
  const now = Date.UTC(2026, 11, 1);
  const day = 86400000;
  const row = function (username, more) {
    log.debug("Entering row().");
    log.debug("Leaving row().");
    return { username: username, activity: 'pqc-passkey-migration',
             row: Object.assign({ invitedAt: now - 10 * day, snoozedUntil: 0,
               asks: 2, skips: 1, doneAt: 0, mails: 0, firstMailedAt: 0,
               lastMailedAt: 0, askedBy: 'policy', profile: 'staff',
               graceDays: 30 }, more) };
  };
  const entries = [
    row('asked', {}),
    row('snoozed', { snoozedUntil: now + day }),
    row('snoozeEnds', { snoozedUntil: now }),
    row('done', { doneAt: now - day, snoozedUntil: now + day }),
    row('doneLate', { doneAt: now - day, graceDays: 1 }),
    row('past', { graceDays: 1, snoozedUntil: now + day }),
    row('atTheDeadline', { graceDays: 10 }),
    row('noTime', { graceDays: 0 }),
    row('aPart', { graceDays: '2.5' }),
    row('mailed', { invitedAt: 0, asks: 0, skips: 0, mails: 2,
      mailedBy: 'pla-1', firstMailedAt: now - 2 * day,
      lastMailedAt: now - day, askedBy: '' }),
    row('neither', { invitedAt: 0, askedBy: null }),
    row('oldNoStamp', { profile: undefined, graceDays: undefined,
      askedBy: undefined, role: 'mfa', invitedAt: now - 40 * day }),
    row('oldEmptyProfile', { profile: '', graceDays: null }),
    row('oldHalf', { profile: '', graceDays: 5 }),
    row('odd', { asks: 'x', skips: '3', mails: 1.5, invitedAt: 'soon' }),
    { username: 'nothing', activity: 'mail', row: {} }];
  const register = new PostLogin(Object.assign({}, { log: log,
    now: function () {
      return now;
    } }));
  const profile = { name: 'default', graceDays: 30 };
  const rows = entries.map(function (entry) {
    return sources.postLoginRow(entry, register, function () {
      return profile;
    });
  });
  log.debug("Leaving postLoginProgress().");
  return { now: now, profile: profile, entries: entries, rows: rows };
}

/**
 * Builds the section.
 *
 * @param {string} root - the repository
 * @returns {Promise<any>} the vectors
 */
async function build(root) {
  log.debug("Entering build().");
  const real = function (name) {
    log.debug("Entering real().");
    log.debug("Leaving real().");
    return require(path.join(root, name));
  };
  const sources = real('report/sources');
  const Catalog = real('report/catalog');
  const Query = real('report/query');
  const Limits = real('report/limits');
  const catalog = new Catalog();
  const query = new Query({ catalog: catalog, limits: new Limits() });
  const keys = passkeys();
  const entries = people(keys);
  const byName = {};
  entries.forEach(function (one) {
    byName[one.attributes.uid[0]] = one;
  });
  const subject = 'urn:uuid:' + entries[0].attributes.entryUUID[0];
  const issued = [
    { configId: 'pid', format: 'dc+sd-jwt', subject: subject, credentials: [
      { holderAlg: 'ES256', channel: 'oid4vci', issuedAt: 3000,
        walletEventAt: 9000 },
      { holderAlg: 'ES256', channel: 'oid4vci', issuedAt: 2000 },
      { holderAlg: 'ES256', channel: 'oid4vci', issuedAt: 1, removedAt: 2 },
      { holderAlg: 'ML-DSA-65', channel: 'admin', issuedAt: 0 }] },
    { configId: 'pid', format: 'mso_mdoc', subject: subject, credentials: [
      { channel: 'oid4vci', issuedAt: 4000 }] }
  ];
  sources.installIssuedRegister({
    rowsForSubject: function () {
      return issued;
    }
  });
  sources.installDirectory({
    directoryIsWindowed: function () {
      return false;
    },
    usersDn: function () {
      return PEOPLE_DN;
    },
    existingUserEntriesAsync: function (names) {
      return Promise.resolve(names.map(function (name) {
        return byName[name] || null;
      }));
    },
    groupsOfUser: function (name) {
      return { groups: name === 'p0' ? [{ cn: 'staff' }, { cn: 'ops' },
        { cn: 'staff' }, { cn: '' }] : [] };
    }
  });
  const read = async function (source) {
    log.debug("Entering read().");
    const document = { source: source, limit: 500,
      select: catalog.source(source).fields.map(function (field) {
        return field.id;
      }),
      where: { op: 'in', field: 'username', value: Object.keys(byName) } };
    const plan = query.validate(document, null).plan;
    const answer = await sources.read(plan, { execution: 'sync' });
    if (!answer.ok) {
      throw new Error(source + ' was not read: ' + JSON.stringify(answer));
    }
    log.debug("Leaving read().");
    return answer.rows;
  };
  const out = {
    entries: entries, issued: issued, groups: { p0: ['staff', 'ops'] },
    users: await read('users'),
    credentialHolders: await read('credentialHolders')
  };
  sources.installDirectory(null);
  sources.installIssuedRegister(null);
  const audit = events();
  out.events = audit;
  out.authActivity = sources.activityRows(audit);
  out.passkeyCeremonies = sources.passkeyCeremonyRows(audit);
  const stored = days();
  out.days = stored;
  out.passkeyHistory = sources.passkeyHistoryRows(stored);
  const policy = { passwordPrimary: true, totpSecondFactor: 'TRUE',
    walletPrimary: 'false', kerberosPrimary: 'true', passkeyPrimary: 1 };
  out.mechanisms = { policy: policy,
    rows: sources.mechanismRows(policy, [], []) };
  const held = attributeSources();
  out.attributeSources = { definitions: held,
                           rows: sources.attributeSourceRows(held) };
  out.postLoginProgress = postLoginProgress(sources,
    real('common/post_login').PostLogin);
  out.passkeyReport = passkeyReport(
    real('common/passkey_report').PasskeyReport, entries, keys);
  out.evidenceFiles = evidenceFiles(
    real('mgmt-api/passkey_report_api').PasskeyReportApi);
  log.debug("Leaving build().");
  return JSON.parse(JSON.stringify(out));
}

module.exports = { build: build };
