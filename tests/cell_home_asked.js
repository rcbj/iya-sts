// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/cell_home_asked.js
//
// WHOSE HOME IS ASKED, AND THAT A RENAME THERE CHANGES NOTHING (#98 D6).
//
//   1. OpenID Connect Native SSO's exchange asks the home cell of the person
//      whose session it is, as a refresh and any other exchange do.
//   2. A person renamed at home, told by a new session or by a refreshed
//      projection, is held here once, under the new name; home is asked
//      about them for a token issued under the old one, and when home says
//      disabled nothing is issued, the first time or the next.
//   3. An entry copied from another cell, with no projection left to say
//      whose it is, is nobody to issue anything for.
//   4. Home tells the other cells of a rename, under the new name, in the
//      realm it was made in.
//   5. A browser's session is confirmed at home after a rename, once
//      `cells.subjectCheckS` has passed.
//   6. Names that change hands, and news that arrives late or out of order:
//      nobody loses their entry to another's rename, and what home revokes
//      ends.
//
// In a CHILD PROCESS serving the stack on a loopback port, with the
// operations home would send, and home's answers supplied.

const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'cell_home_asked',
  level: process.env.LOG_LEVEL || 'info' });

const MARK = 'CHA-FINDINGS ';

function child() {
  const ROOT = process.env.CHA_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    // What a process does with a projection another one stored.
    const early = require(ROOT + '/common/realms');
    const declare = early.map;
    let stored = null;
    early.map = function (options) {
      if (options && options.persist === 'cells.projections') {
        stored = options.reconcile;
      }
      return declare.apply(early, arguments);
    };
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const nodeCrypto = require('crypto');
    const applications = require(ROOT + '/common/applications');
    const authn = require(ROOT + '/authn/authn');
    const cells = require(ROOT + '/common/cells');
    const channel = require(ROOT + '/common/cell_channel');
    const cellSessions = require(ROOT + '/common/cell_sessions');
    const deliveries = require(ROOT + '/common/cell_deliveries');
    const devices = require(ROOT + '/common/devices');
    const directory = require(ROOT + '/ldap/ldap_server');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const HttpStatus = require(ROOT + '/common/http_status');
    const persistence = require(ROOT + '/persistence/persistence');
    const realms = require(ROOT + '/common/realms');
    const HOME = realms.DEFAULT_ID;
    const server = require('http').createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;
    const T = 'urn:ietf:params:oauth:token-type:';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const SECRET = 'cha-confidential-secret-0123456789abcdef';
    ['cha-first', 'cha-second'].forEach(function (id) {
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: { oauthClientId: id,
          oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://' + id + '.example/cb'],
          oauthAllowedScope: ['openid', 'offline_access', 'device_sso'],
          oauthGlobalConsent: ['openid', 'offline_access', 'device_sso'],
          oauthNativeSso: 'TRUE', oauthNativeSsoGroup: 'cha.vendor',
          oauthGrantType: ['password', 'refresh_token', EXCHANGE] } });
      note(made && made.ok, 'precondition: ' + id, JSON.stringify(made)
        .slice(0, 300));
    });
    const send = async function (to, form, client) {
      const res = await fetch(at + to, { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(Object.assign({ client_secret: SECRET,
          client_id: client || 'cha-first' }, form)).toString() });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : {} };
    };
    const part = function (jwt, i) {
      return JSON.parse(Buffer.from(String(jwt).split('.')[i], 'base64url')
        .toString('utf8'));
    };

    // Home, cell "b": the operations it calls here, and what it answers.
    const ops = {};
    const kept = { register: channel.registerOp, call: channel.call,
      isMulti: cells.isMulti, deliver: deliveries.deliver };
    channel.registerOp = function (name, act) {
      ops[name] = act;
    };
    const here = new cellSessions.CellSessions();
    here.install();
    channel.registerOp = kept.register;
    let says = 'active';
    let asked = [];
    // Something that happens here while home is being asked.
    let meanwhile = null;
    channel.call = async function (cell, op, body) {
      asked.push(op + ' ' + cell + ' ' + body.uuid);
      if (meanwhile) {
        const act = meanwhile;
        meanwhile = null;
        await act();
      }
      if (says === 'down') {
        throw new Error('unreachable');
      }
      return { state: says };
    };
    const multi = function (on) {
      cells.isMulti = function () {
        return on;
      };
    };
    const from = { peer: 'b' };
    const setUp = async function (name) {
      multi(false);
      directory.createUser(name, { invent: false });
      const tokens = (await send('/oauth2/token', { grant_type: 'password',
        username: name, password: 'anything',
        scope: 'openid offline_access' })).json;
      const session = authn.startSession({ set: function () {}, req: null },
                                         name, ['pwd'], '1', 'the test');
      const entry = directory.existingUserEntry(name);
      const uuid = String(helpers.subjectForName(name))
        .replace('urn:uuid:', '');
      const projection = { dn: String(entry.dn), name: name, uuid: uuid,
        home: 'b', attributes: Object.assign({}, entry.attributes) };
      multi(true);
      await ops['adopt-session']({ realm: '', session: session,
        projection: projection }, from);
      return { tokens: tokens, session: session, projection: projection };
    };
    const ask = async function (state, form, client) {
      says = state;
      asked = [];
      const r = await send('/oauth2/token', form, client);
      return { token: r.json.access_token,
        issued: !!(r.json.access_token || r.json.refresh_token),
        status: r.status, error: r.json.error, asked: asked.slice(),
        text: r.status + ' ' + JSON.stringify([asked, r.json])
          .slice(0, 400) };
    };

    // --- 1. Native SSO.
    const alice = await setUp('cha-alice');
    const nativeOf = function (who) {
      const device = devices.issueForSession({ username: who.projection.name,
        clientId: 'cha-first', sessionId: who.session.id });
      const sample = part(who.tokens.id_token, 1);
      const alg = String(part(who.tokens.id_token, 0).alg);
      const digest = nodeCrypto.createHash('sha' + (alg.replace(/\D/g, '') ||
        '512')).update(device.secret).digest();
      const idToken = helpers.signJwtAs(Object.assign({}, sample, {
        sid: who.session.id, jti: 'cha-' + who.projection.name,
        azp: 'cha-first',
        ds_hash: digest.subarray(0, digest.length / 2).toString('base64url')
      }), alg);
      return { grant_type: EXCHANGE, audience: sample.iss,
        subject_token: idToken, subject_token_type: T + 'id_token',
        actor_token: device.secret, scope: 'openid',
        actor_token_type: 'urn:openid:params:token-type:device-secret' };
    };
    const native = nativeOf(alice);
    const question = 'subject-state b ' + alice.projection.uuid;
    let r = await ask('active', native, 'cha-second');
    note(r.issued && r.asked.join() === question, '1. Native SSO gives the ' +
      'second application tokens once home has confirmed the person',
         r.text);
    r = await ask('down', native, 'cha-second');
    note(!r.issued && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
         r.asked.join() === question &&
         r.error === 'temporarily_unavailable',
         '1. and none while home does not answer', r.text);
    r = await ask('disabled', native, 'cha-second');
    note(!r.issued && r.error === 'invalid_grant' &&
         r.asked.join() === question, '1. nor where home says disabled',
         r.text);
    r = await ask('active', native, 'cha-second');
    note(!r.issued, '1. which ended the session it came from', r.text);

    // --- 2. Renamed at home.
    const renames = {
      'a new session': async function (who, moved) {
        await ops['adopt-session']({ realm: '', session: { id: 'cha-' +
          moved.name, user: { username: moved.name }, events: [] },
        projection: moved }, from);
      },
      'a refreshed projection': async function (who, moved) {
        await ops['refresh-projection']({ realm: '', projection: moved },
                                        from);
      },
      'a refreshed projection of the same place': async function (who, moved) {
        await ops['refresh-projection']({ realm: '', projection:
          Object.assign({}, moved, { dn: who.projection.dn,
            attributes: Object.assign({}, who.projection.attributes,
              { uid: [moved.name, who.projection.name] }) }) }, from);
      }
    };
    let n = 0;
    for (const how of Object.keys(renames)) {
      n += 1;
      const old = 'cha-old' + n;
      const name = 'cha-new' + n;
      const who = await setUp(old);
      const uuid = who.projection.uuid;
      await renames[how](who, Object.assign({}, who.projection, {
        dn: who.projection.dn.replace(old, name), name: name,
        attributes: Object.assign({}, who.projection.attributes,
                                  { uid: [name] }) }));
      const at2 = directory.existingUserEntry(name);
      const at1 = directory.existingUserEntry(old);
      note(helpers.nameForSubject('urn:uuid:' + uuid) === name && at2 &&
           (!at1 || at1.dn === at2.dn), '2. told by ' + how + ', the person ' +
        'is held here once, under the new name', JSON.stringify([
        helpers.nameForSubject('urn:uuid:' + uuid), at1 && at1.dn,
        at2 && at2.dn]));
      const refresh = { grant_type: 'refresh_token',
        refresh_token: who.tokens.refresh_token };
      const exchange = { grant_type: EXCHANGE,
        subject_token: who.tokens.access_token,
        subject_token_type: T + 'access_token' };
      for (const one of [['a refresh', refresh], ['an exchange', exchange]]) {
        r = await ask('down', one[1]);
        note(!r.issued && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
             r.asked.join() ===
             'subject-state b ' + uuid, '2. told by ' + how + ', home is ' +
          'asked about them for ' + one[0], r.text);
      }
      r = await ask('disabled', refresh);
      note(!r.issued && r.asked.length === 1, '2. told by ' + how +
        ', home says disabled and nothing is issued', r.text);
      for (const one of [['a refresh', refresh], ['an exchange', exchange]]) {
        r = await ask('active', one[1]);
        note(!r.issued, '2. told by ' + how + ', nor by ' + one[0] +
          ' after it', r.text);
      }
      multi(false);
      const live = await send('/oauth2/introspect',
                              { token: who.tokens.access_token });
      multi(true);
      note(live.json.active === false && !authn.sessionById(who.session.id),
           '2. told by ' + how + ', and what they held here has ended',
           JSON.stringify([live.json, !!authn.sessionById(who.session.id)])
             .slice(0, 400));
    }

    // --- 3. A copy with nothing to say whose it is.
    const left = await setUp('cha-left');
    await ops['revoke-subject']({ realm: '', uuid: left.projection.uuid },
                                from);
    persistence.materializeEntry(HOME, left.projection.dn.toLowerCase(), {
      dn: left.projection.dn, attributes: left.projection.attributes,
      origin: 'projection:b' });
    for (const by of ['cha-left', 'urn:uuid:' + left.projection.uuid]) {
      const said = await cellSessions.confirmSubject('', by, true);
      note(said.ok === false, '3. a copied entry with no projection is not ' +
        'taken for a person homed here, by ' + by.slice(0, 9),
           JSON.stringify(said));
    }
    multi(false);
    directory.createUser('cha-local', { invent: false });
    multi(true);
    note((await cellSessions.confirmSubject('', 'cha-local', true)).ok &&
         (await cellSessions.confirmSubject('',
           helpers.subjectForName('cha-local'), true)).ok,
         '3. and one who is homed here is confirmed without asking');

    const byUuid = directory.entryByUuid;
    directory.entryByUuid = function () {
      throw new Error('the store did not answer');
    };
    const unread = await cellSessions.confirmSubject('',
      'urn:uuid:' + left.projection.uuid, true);
    directory.entryByUuid = byUuid;
    note(!unread.ok && unread.unanswered, '3. and where the directory cannot ' +
      'be read, nobody is confirmed and the same request may be sent again',
         JSON.stringify(unread));

    // --- 5. A browser's session, after a rename.
    const renamed = function (who, name) {
      const p = who.projection;
      return Object.assign({}, p, { dn: p.dn.replace(p.name, name),
        name: name, attributes: Object.assign({}, p.attributes,
                                              { uid: [name] }) });
    };
    const refreshed = async function (projection) {
      await ops['refresh-projection']({ realm: '', projection: projection },
                                      from);
    };
    const recheck = async function (session) {
      const value = config.value;
      const sessionOf = authn.sessionOf;
      config.value = function (key) {
        return key === 'cells.subjectCheckS' ? 0
          : value.apply(config, arguments);
      };
      authn.sessionOf = function () {
        return session;
      };
      says = 'disabled';
      asked = [];
      await new Promise(function (done) {
        here.middleware()({ path: '/oauth2/authorize' }, {}, done);
      });
      config.value = value;
      authn.sessionOf = sessionOf;
      return asked.slice();
    };
    for (const how of ['refreshed', 'adopted']) {
      const who = await setUp('cha-seat-' + how);
      const moved = renamed(who, 'cha-seated-' + how);
      if (how === 'refreshed') {
        await refreshed(moved);
      } else {
        await ops['adopt-session']({ realm: '', session: { id: 'cha-seated',
          user: { username: moved.name }, events: [] }, projection: moved },
                                   from);
      }
      const questions = await recheck(authn.sessionById(who.session.id));
      note(questions.length === 1 && !authn.sessionById(who.session.id),
           '5. ' + how + ' under a new name, a browser session is asked ' +
        'about at home and ends when home says disabled',
           JSON.stringify(questions));
    }

    // --- 6. Names that change hands.
    const dnOf = function (who) {
      const entry = directory.entryByUuid(who.projection.uuid);
      return entry ? String(entry.dn) : '';
    };
    const active = async function (token) {
      multi(false);
      const r = await send('/oauth2/introspect', { token: token });
      multi(true);
      return r.json.active;
    };
    // At home the second took a third name and the first then took theirs;
    // told here the other way round.
    const one = await setUp('cha-one');
    const two = await setUp('cha-two');
    const oneMoved = renamed(one, 'cha-two');
    const twoMoved = renamed(two, 'cha-three');
    await refreshed(oneMoved);
    await refreshed(twoMoved);
    note(dnOf(one) === oneMoved.dn && dnOf(two) === twoMoved.dn,
         '6. a name that changed hands, told in the other order, leaves both ' +
      'of them their entry', JSON.stringify([dnOf(one), dnOf(two)]));
    await ops['revoke-subject']({ realm: '', uuid: one.projection.uuid },
                                from);
    note(await active(one.tokens.access_token) === false &&
         !authn.sessionById(one.session.id) &&
         await active(two.tokens.access_token) === true &&
         !!authn.sessionById(two.session.id) && dnOf(two) === twoMoved.dn,
         '6. and home\'s revocation of one ends theirs and not the other\'s');
    // Told of the first half only, the second has no entry until the rest.
    const three = await setUp('cha-four');
    const four = await setUp('cha-five');
    await refreshed(renamed(three, 'cha-five'));
    await ops['revoke-subject']({ realm: '', uuid: four.projection.uuid },
                                from);
    note(await active(four.tokens.access_token) === false &&
         !authn.sessionById(four.session.id),
         '6. and one whose place was taken is ended too');

    // Somebody homed here now has the old place.
    const gone = await setUp('cha-gone');
    const local = require('crypto').randomUUID();
    persistence.materializeEntry(HOME, gone.projection.dn.toLowerCase(), {
      dn: gone.projection.dn, origin: 'admin',
      attributes: Object.assign({}, gone.projection.attributes,
                                { entryuuid: [local] }) });
    await refreshed(renamed(gone, 'cha-went'));
    note(!!directory.entryByUuid(local), '6. a rename takes nobody else out ' +
      'of the place it leaves');

    // One arriving at the place of somebody homed here.
    multi(false);
    directory.createUser('cha-settled', { invent: false });
    const settled = String(helpers.subjectForName('cha-settled'));
    const guest = await setUp('cha-guest');
    await refreshed(renamed(guest, 'cha-settled'));
    note(helpers.subjectForName('cha-settled') === settled && dnOf(guest) &&
         helpers.nameForSubject('urn:uuid:' + guest.projection.uuid) !==
           'cha-settled', '6. nor does one sent to the place of somebody ' +
      'homed here take it, and both are held', dnOf(guest));
    note(!cellSessions.isProjected('', 'name', 'cha-settled') &&
         cellSessions.isProjected('', 'name', guest.projection.uuid),
         '6. and it is under their identifier that they are held');

    // A new session under a name another person here still has.
    const first = await setUp('cha-six');
    const next = await setUp('cha-seven');
    await ops['adopt-session']({ realm: '', session: { id: 'cha-eight',
      user: { username: 'cha-six' }, events: [] },
    projection: renamed(next, 'cha-six') }, from);
    note(dnOf(first) && dnOf(next) === first.projection.dn,
         '6. nor does a new session cost the one who had the name theirs',
         JSON.stringify([dnOf(first), dnOf(next)]));

    // Native SSO, for a person whose old name is another's now.
    const single = await setUp('cha-sso');
    const taker = await setUp('cha-taker');
    const theirSso = nativeOf(single);
    await refreshed(renamed(single, 'cha-sso-new'));
    await refreshed(renamed(taker, 'cha-sso'));
    r = await ask('down', theirSso, 'cha-second');
    note(!r.issued && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
         r.asked.join() ===
         'subject-state b ' + single.projection.uuid, '6. Native SSO asks ' +
      'about the person whose session it is, not the one with their old name',
         r.text);
    r = await ask('active', theirSso, 'cha-second');
    note(!r.issued || (part(r.token, 1).sub === 'urn:uuid:' +
         single.projection.uuid && part(r.token, 1).username !== 'cha-sso'),
         '6. and issues nothing that names the other', r.text);
    r = await ask('disabled', theirSso, 'cha-second');
    note(!r.issued && !authn.sessionById(single.session.id) &&
         !!authn.sessionById(taker.session.id), '6. and disabled ends one ' +
      'session and not the other', r.text);

    // Their entry is not in this process when home ends what they hold.
    const absent = await setUp('cha-absent');
    persistence.dematerializeEntry(HOME, absent.projection.dn.toLowerCase());
    await ops['revoke-subject']({ realm: '', uuid: absent.projection.uuid },
                                from);
    note(await active(absent.tokens.access_token) === false &&
         !authn.sessionById(absent.session.id) &&
         !directory.entryByUuid(absent.projection.uuid),
         '6. what a person holds ends where their entry is not here');

    // The same, where somebody homed here has their place.
    const ousted = await setUp('cha-ousted');
    const resident = nodeCrypto.randomUUID();
    persistence.materializeEntry(HOME, ousted.projection.dn.toLowerCase(), {
      dn: ousted.projection.dn, origin: 'admin',
      attributes: Object.assign({}, ousted.projection.attributes,
                                { entryuuid: [resident] }) });
    await ops['revoke-subject']({ realm: '', uuid: ousted.projection.uuid },
                                from);
    const stays = directory.entryByUuid(resident);
    note(await active(ousted.tokens.access_token) === false && stays &&
         stays.dn === ousted.projection.dn, '6. and costs whoever has their ' +
      'place nothing', JSON.stringify(stays && stays.dn));

    // Native SSO under the name the person has now.
    const same = await setUp('cha-same');
    const sameSso = nativeOf(same);
    await refreshed(Object.assign({}, same.projection, { name: 'cha-same-new',
      attributes: Object.assign({}, same.projection.attributes,
                                { uid: ['cha-same-new', 'cha-same'] }) }));
    r = await ask('active', sameSso, 'cha-second');
    note(r.issued && part(r.token, 1).username === 'cha-same-new' &&
         part(r.token, 1).sub === 'urn:uuid:' + same.projection.uuid,
         '6. Native SSO names a renamed person as they are named now',
         r.text);

    // Their rename arrives while home is being asked about them.
    const moving = await setUp('cha-moving');
    meanwhile = function () {
      return refreshed(renamed(moving, 'cha-moved-on'));
    };
    r = await ask('disabled', { grant_type: 'refresh_token',
      refresh_token: moving.tokens.refresh_token });
    note(!r.issued && !dnOf(moving) &&
         await active(moving.tokens.access_token) === false,
         '6. and one renamed while home was asked leaves nothing here',
         r.text + ' ' + dnOf(moving));

    // Another process of this cell, brought up to date from the store.
    const reader = await setUp('cha-read');
    const read = Object.assign({}, renamed(reader, 'cha-reader'));
    stored.restore(reader.projection.uuid, read, reader.projection, HOME);
    note(dnOf(reader) === read.dn &&
         !directory.existingUserEntry('cha-read'), '6. a process told by the ' +
      'store of a rename holds the person once', dnOf(reader));

    // --- 4. At home: a person whose session another cell holds is renamed.
    multi(false);
    directory.createUser('cha-home', { invent: false });
    const mine = authn.startSession({ set: function () {}, req: null },
                                    'cha-home', ['pwd'], '1', 'the test');
    multi(true);
    const transfer = require(ROOT + '/common/cell_transfer');
    const placement = require(ROOT + '/common/cell_placement');
    const was = { decision: transfer.holdDecision, sessionOf: authn.sessionOf,
      affinity: placement.setAffinityOnAnswer };
    transfer.holdDecision = function () {
      return { allowed: true, why: 'the test' };
    };
    authn.sessionOf = function () {
      return mine;
    };
    placement.setAffinityOnAnswer = function () {};
    channel.call = async function () {
      return { adopted: true };
    };
    const told = [];
    deliveries.deliver = function (cell, op, body) {
      told.push({ cell: cell, op: op, projection: body.projection });
    };
    await here.maybeExport({ stsCellRelay: { from: 'c' },
                             path: '/oauth2/authorize' }, {});
    transfer.holdDecision = was.decision;
    authn.sessionOf = was.sessionOf;
    placement.setAffinityOnAnswer = was.affinity;
    const entry = directory.existingUserEntry('cha-home');
    const dn = String(entry.dn).replace('cha-home', 'cha-moved');
    const moved = { dn: dn, origin: entry.origin,
      attributes: Object.assign({}, entry.attributes, { uid: ['cha-moved'] }) };
    told.length = 0;
    persistence.dematerializeEntry(HOME, String(entry.dn).toLowerCase());
    persistence.materializeEntry(HOME, dn.toLowerCase(), moved);
    here.onPersonWritten(HOME, dn.toLowerCase(), moved);
    note(told.length === 1 && told[0].cell === 'c' &&
         told[0].op === 'refresh-projection' && told[0].projection &&
         told[0].projection.name === 'cha-moved' &&
         told[0].projection.dn === dn, '4. home tells the cell that holds a ' +
      'session of a renamed person, under the new name', JSON.stringify(told)
      .slice(0, 400));

    told.length = 0;
    here.onPersonWritten(HOME, dn.toLowerCase(), Object.assign({}, moved, {
      attributes: Object.assign({}, moved.attributes,
                                { entryuuid: [nodeCrypto.randomUUID()] }) }));
    note(!told.length, '4. and nothing about one nobody elsewhere holds',
         JSON.stringify(told).slice(0, 200));

    // A delivery tried again says how the person is by then.
    const queuedThen = { realm: '', projection: Object.assign({},
      cellSessions.projectionOf('cha-moved'), { name: 'cha-home',
        attributes: { uid: ['cha-home'], memberof: ['cn=left'] } }) };
    const sent = cellSessions.refreshNow(queuedThen).projection;
    note(sent.name === 'cha-moved' && !sent.attributes.memberof &&
         sent.home === cells.id(), '4. and a delivery tried later says how ' +
      'they are then', JSON.stringify(sent).slice(0, 300));

    const carried = [];
    channel.call = async function (cell, op, body) {
      carried.push(body);
      return { refreshed: true };
    };
    kept.deliver.call(deliveries, 'c', 'refresh-projection', queuedThen);
    for (let i = 0; i < 100 && !carried.length; i += 1) {
      await new Promise(function (r) { setTimeout(r, 50); });
    }
    note(carried.length === 1 && carried[0].projection.name === 'cha-moved',
         '4. which is what the delivery carries', JSON.stringify(carried)
        .slice(0, 300));
    channel.call = async function () {
      return { adopted: true };
    };

    // In a realm of its own, from outside it, as the store's flush calls.
    multi(false);
    realms.create({ id: 'cha-realm', name: 'cha-realm',
                    domain: 'cha-realm.example' });
    let theirs = null;
    transfer.holdDecision = function () {
      return { allowed: true, why: 'the test' };
    };
    placement.setAffinityOnAnswer = function () {};
    await realms.run(realms.get('cha-realm'), async function () {
      directory.createUser('cha-inside', { invent: false });
      const session = authn.startSession({ set: function () {}, req: null },
                                         'cha-inside', ['pwd'], '1', 'test');
      authn.sessionOf = function () {
        return session;
      };
      multi(true);
      await here.maybeExport({ stsCellRelay: { from: 'c' },
                               path: '/oauth2/authorize' }, {});
      theirs = directory.existingUserEntry('cha-inside');
    });
    transfer.holdDecision = was.decision;
    authn.sessionOf = was.sessionOf;
    placement.setAffinityOnAnswer = was.affinity;
    told.length = 0;
    here.onPersonWritten('cha-realm', String(theirs.dn).toLowerCase(), theirs);
    note(told.length === 1 && told[0].projection.name === 'cha-inside',
         '4. and tells of a change in another realm', JSON.stringify(told)
        .slice(0, 300));

    channel.call = kept.call;
    cells.isMulti = kept.isMulti;
    deliveries.deliver = kept.deliver;
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    process.stdout.write('\n' + process.env.CHA_MARK +
                         JSON.stringify(findings) + '\n', function () {
      process.exit(0);
    });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const ran = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'],
    { cwd: path.join(__dirname, '..'), encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      env: Object.assign({}, process.env, {
        CHA_ROOT: path.join(__dirname, '..'), CHA_MARK: MARK,
        STS_HTTPS: 'false', LOG_LEVEL: 'fatal' }) });
  const said = String(ran.stdout || '').split('\n').filter(function (line) {
    return line.indexOf(MARK) === 0;
  })[0];
  t.check(!!said, 'the child reported what it found',
          String(ran.stderr || '').slice(-1500));
  JSON.parse(said ? said.slice(MARK.length) : '[]').forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'cell_home_asked',
  describe: 'the home cell is asked for Native SSO, and about a person ' +
            'renamed there',
  run: run
};
