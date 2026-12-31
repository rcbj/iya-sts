// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ended_by_entry.js
//
// ---------------------------------------------------------------------------
// WHAT A PERSON HOLDS ENDS BY THEIR ENTRY (2026-12-31).
//
// An entry is named by one value and may answer to others: `cn=ann` with a
// `uid` of `ann6`, a `uid` in another case, two `uid` values, a name kept
// across a rename. Whichever of them a sign-out is given, and whichever each
// thing was filed under, it is one person's (`ldap_server.js`'s
// `holderNamed()`). In a child process per mode, over real sockets, each of
// those people holds an LDAP connection (LDAPS in product), a browser session,
// an access and a refresh token, a Kerberos sign-in and a GNAP grant, and:
//
//   A. EVERY WAY TO END THEM ENDS ALL OF IT: disabled over LDAP, from the
//      console by either name or in another case, by a SCIM write; deleted
//      over LDAP and by SCIM; signed out everywhere by each name and by
//      subject. Somebody else, signed in beside them, keeps everything.
//   B. NAMESAKES: `cn=ann` with `uid: ann6` beside `uid=ann`. Ending one
//      leaves the other alone, both ways round, and so does deleting one.
//   C. MADE AGAIN under the same `uid`: a role given by that name is not
//      theirs, and what they hold is not ended with the first one's.
//   D. A REQUEST WORKER hands the front process who it is, and the front
//      process closes that person's connections; a bare name is still read.
//   E. ANOTHER NODE'S INSTRUCTION closes this node's connection of that
//      person, by the entry; one that has the name alone, by the name. This
//      node's own instruction carries both.
//   F. AN ENTRY NAMED BY A CREDENTIAL ATTRIBUTE is known by its `uid`, and no
//      audit row or log line has the value.
//
// NOT COVERED: two containers over one store. E hands this process the row
// another node would have written.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'ended_by_entry',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const PASSWORD = 'Ee-' + process.pid + '-Correct.Horse.Battery.Staple.42';
// A value an older version let an entry be named by.
const NAMED = 'Ee-' + process.pid + '-Named.By.This.43';

// What the child does, in the mode its environment names.
async function inTheChild() {
  log.debug('Entering inTheChild().');
  const findings = [];
  const note = function (ok, what, detail) {
    log.debug('Entering note().');
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
    log.debug('Leaving note().');
  };
  const product = process.env.STS_MODE === 'product';
  try {
    if (product) {
      const keystore = require('../common/keystore');
      keystore.reset();
      keystore.setStore({
        loadKeys: function () { return Promise.resolve([]); },
        saveKeys: function () { return Promise.resolve(); },
        deleteKeys: function () { return Promise.resolve(); } });
      await keystore.start();
    }
    // THE LOG AT `info`, KEPT RATHER THAN PRINTED.
    const logged = [];
    process.stdout.write = function (chunk) {
      logged.push(String(chunk));
      const done = arguments[arguments.length - 1];
      if (typeof done === 'function') {
        done();
      }
      return true;
    };
    require('../common/protocol_stack');
    const http = require('http');
    const ldapjs = require('ldapjs');
    const app = require('../common/app');
    const applications = require('../common/applications');
    const config = require('../common/config');
    const authn = require('../authn/authn');
    const accountState = require('../common/account_state');
    const adminActions = require('../admin-core/admin_actions');
    const credentials = require('../common/credentials');
    const crypto = require('crypto');
    const kcrypto = require('../kerberos/krb5_crypto');
    const kdc = require('../kerberos/krb5_kdc');
    const msgs = require('../kerberos/krb5_messages');
    const principals = require('../kerberos/krb5_principals');
    const ldap = require('../ldap/ldap_server');
    const logout = require('../logout/logout');
    const store = require('../gnap/gnap_store');
    const stats = require('../common/admin_stats');
    const roles = require('../common/roles');
    const screen = require('./tools/authn_screen');
    const adminRbac = require('../admin-ui/admin_rbac');
    const audit = require('../common/audit');
    const clusterConnections = require('../ldap/ldap_cluster_connections');
    const pool = require('../common/request_pool');
    const realms = require('../common/realms');
    const revocation = require('../gnap/gnap_revocation');
    config.setOverride('oauth2.consentRequired', false);
    const usersDn = ldap.usersDn();
    const entryAt = function (dn) {
      log.debug('Entering entryAt().');
      log.debug('Leaving entryAt().');
      return ldap.entries.get(ldap.normalizeDn(dn));
    };

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const SECRET = 'ended-by-entry-secret-0123456789abcdef';
    const REDIRECT = 'https://rp.ended.example/cb';
    const CLIENT = 'ee-client';
    applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
        oauthRedirectUri: [REDIRECT],
        oauthGrantType: ['authorization_code', 'refresh_token'],
        oauthAllowedScope: ['openid', 'offline_access'],
        oauthTokenEndpointAuthMethod: 'client_secret_basic' } });

    const call = function (method, where, jar, form, basic) {
      log.debug('Entering call().');
      log.debug('Leaving call().');
      return new Promise(function (resolve, reject) {
        const body = form ? new URLSearchParams(form).toString() : '';
        const headers = {};
        if (Object.keys(jar).length) {
          headers.cookie = Object.keys(jar).map(function (k) {
            return k + '=' + jar[k];
          }).join('; ');
        }
        if (form) {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        if (basic) {
          headers.authorization = 'Basic ' +
            Buffer.from(CLIENT + ':' + SECRET).toString('base64');
        }
        const req = http.request({ host: '127.0.0.1', port: port,
          path: String(where).replace(/^https?:\/\/[^/]+/, ''),
          method: method, headers: headers }, function (res) {
          let text = '';
          (res.headers['set-cookie'] || []).forEach(function (line) {
            const pair = line.split(';')[0];
            jar[pair.slice(0, pair.indexOf('='))] =
              pair.slice(pair.indexOf('=') + 1);
          });
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, text: text,
                      location: String(res.headers.location || '') });
          });
        });
        req.on('error', reject);
        req.end(body);
      });
    };
    const partOf = function (jwt) {
      log.debug('Entering partOf().');
      log.debug('Leaving partOf().');
      return JSON.parse(Buffer.from(String(jwt).split('.')[1], 'base64url')
        .toString('utf8'));
    };
    // A sign-in in a browser of its own: its session and its tokens.
    const signIn = async function (username) {
      log.debug('Entering signIn().');
      const jar = {};
      const verifier = crypto.randomBytes(32).toString('base64url');
      let r = await call('GET', '/oauth2/authorize?' + new URLSearchParams({
        client_id: CLIENT, response_type: 'code', redirect_uri: REDIRECT,
        scope: 'openid offline_access', state: 's',
        nonce: 'n' + crypto.randomBytes(6).toString('hex'),
        code_challenge: crypto.createHash('sha256').update(verifier)
          .digest('base64url'), code_challenge_method: 'S256' }), jar);
      const sent = await screen.submit({ port: port, jar: jar,
        at: r.location, fields: { action: 'login', username: username,
                                  password: PASSWORD } });
      if (sent.next !== 'redirect') {
        throw new Error('no sign-in of ' + username + ': ' + sent.next + ' ' +
                        String(sent.text).slice(0, 300));
      }
      r = await call('GET', sent.location, jar);
      const code = new URL(r.location).searchParams.get('code');
      const got = JSON.parse((await call('POST', '/oauth2/token', {},
        { grant_type: 'authorization_code', code: code,
          redirect_uri: REDIRECT, code_verifier: verifier }, true)).text);
      if (!got.id_token || !got.access_token) {
        throw new Error('no tokens: ' + JSON.stringify(got).slice(0, 300) +
                        ' after ' + r.location);
      }
      const id = partOf(got.id_token);
      log.debug('Leaving signIn().');
      return { sid: id.sid, access: got.access_token,
               refresh: got.refresh_token, name: authn.sessionById(id.sid) &&
               authn.sessionById(id.sid).user.username };
    };

    // --- the directory over a socket
    const ready = await ldap.listen().whenReady;
    const anchors = require('../tls/tls_server').trustAnchorPems();
    const connect = async function (dn) {
      log.debug('Entering connect().');
      const client = ldapjs.createClient({
        url: product ? 'ldaps://127.0.0.1:' + ready.ldapsPort
                     : 'ldap://127.0.0.1:' + ready.port,
        reconnect: false, tlsOptions: { ca: anchors } });
      const one = { closed: false };
      ['error', 'close'].forEach(function (event) {
        client.on(event, function () { one.closed = true; });
      });
      one.ask = function (operation) {
        const rest = Array.prototype.slice.call(arguments, 1);
        return new Promise(function (resolve) {
          setTimeout(resolve, 20000, 'no answer').unref();
          client[operation].apply(client, rest.concat(function (e) {
            resolve(e ? String(e.name) + ' ' + e.message : 'done');
          }));
        });
      };
      one.end = function () { client.destroy(); };
      const bound = await one.ask('bind', dn, PASSWORD);
      if (bound !== 'done') {
        throw new Error('no bind as ' + dn + ': ' + bound);
      }
      log.debug('Leaving connect().');
      return one;
    };
    const attribute = function (type, values) {
      log.debug('Entering attribute().');
      log.debug('Leaving attribute().');
      return new ldapjs.Attribute({ type: type, values: [].concat(values) });
    };
    const ADMIN = 'ee-operator';
    ldap.createUser(ADMIN, { invent: false, attributes: { givenName: ['E'],
      sn: ['O'], mail: [ADMIN + '@ended.test'] } });
    credentials.setPassword(ADMIN, PASSWORD);
    adminRbac.grant(ADMIN, 'write', { via: 'test' });
    const admin = await connect(ldap.existingUserEntry(ADMIN).dn);
    const must = function (said, what) {
      log.debug('Entering must().');
      if (said !== 'done') {
        throw new Error(what + ': ' + said);
      }
      log.debug('Leaving must().');
    };
    const replace = function (dn, name, value) {
      log.debug('Entering replace().');
      log.debug('Leaving replace().');
      return admin.ask('modify', dn, new ldapjs.Change({
        operation: value === null ? 'delete' : 'replace',
        modification: attribute(name, value === null ? [] : value) }));
    };

    const holds = function (role, name) {
      log.debug('Entering holds().');
      log.debug('Leaving holds().');
      return ((roles.read(role) || {}).users || []).some(function (one) {
        return String(one).toLowerCase() === name.toLowerCase();
      });
    };
    const closed = async function (connection) {
      log.debug('Entering closed().');
      for (let i = 0; i < 100 && !connection.closed; i += 1) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
      log.debug('Leaving closed().');
      return connection.closed;
    };

    // THE SHAPES: the name of the entry and its `uid` values.
    let turn = 0;
    const SHAPES = {
      plain: function (n) {
        return { rdn: 'uid=' + n, uid: [n] };
      },
      'cn RDN': function (n) {
        return { rdn: 'cn=' + n, uid: [n + '6'] };
      },
      'other case': function (n) {
        return { rdn: 'uid=' + n.toUpperCase(), uid: [n] };
      },
      'two uids': function (n) {
        return { rdn: 'uid=' + n, uid: [n + 'first', n] };
      },
      renamed: function (n) {
        return { rdn: 'uid=' + n, uid: [n], to: 'uid=' + n + 'now' };
      }
    };
    const make = async function (shape, given) {
      log.debug('Entering make().');
      turn += 1;
      const n = 'ee' + turn + 'x';
      const s = given || SHAPES[shape](n);
      const p = { dn: s.rdn + ',' + usersDn, shape: shape };
      must(await admin.ask('add', p.dn, [
        attribute('objectClass', ['top', 'inetOrgPerson']),
        attribute('cn', n), attribute('sn', 'One'),
        attribute('givenName', 'Ended'), attribute('uid', s.uid),
        attribute('mail', n + '@ended.test'),
        attribute('userPassword', PASSWORD)]), 'add ' + p.dn);
      delete entryAt(p.dn).attributes.pwdreset;
      if (product) {
        await require('../kerberos/krb5_person_keys').idle();
      }
      const uids = (entryAt(p.dn).attributes.uid || []).map(String);
      p.uuid = String(entryAt(p.dn).attributes.entryuuid);
      p.conn = await connect(p.dn);
      p.signed = await signIn(uids[0]);
      p.tickets = [];
      p.rdn0 = p.dn.split(',')[0].split('=')[1];
      for (const name of Array.from(new Set(uids.concat(given ? []
        : [p.rdn0])))) {
        const e = await askKdc(name);
        if (e === 25 || e === 'as-rep') {
          p.tickets.push(name);
        }
      }
      const grant = store.newGrant({ as: 'default',
        grantEndpoint: 'https://as.example/gnap',
        client: { identifier: 'ee-gnap', key: null, proof: 'httpsig',
                  display: { name: 'ee', declared: [] } },
        request: { tokens: [], multiple: false, subject: null,
                   interact: null },
        ro: { username: uids[0], sessionId: null, authTime: 1,
              amr: ['pwd'], sub: 'urn:uuid:' + p.uuid },
        decision: { approved: true, tokens: [], subject: false },
        delivered: true, polls: 0, state: store.STATE.APPROVED,
        grantExpiresAt: Math.floor(Date.now() / 1000) + 3600,
        subjectAuthorizedBy: null, finalization: null });
      p.grant = grant;
      if (s.to) {
        must(await admin.ask('modifyDN', p.dn, s.to), 'rename ' + p.dn);
        p.dn = s.to + ',' + usersDn;
        // The client keeps the old name beside the new one.
        const now = entryAt(p.dn).attributes.uid.map(String);
        if (now.length < 2) {
          must(await replace(p.dn, 'uid', uids.concat(now)), 'keep the name');
        }
      }
      p.uids = entryAt(p.dn).attributes.uid.map(String);
      p.rdn = p.dn.split(',')[0].split('=')[1];
      log.debug('Leaving make().');
      return p;
    };
    // An entry given a name no door gives one, then written to as any other.
    const placed = async function (p, rdn) {
      log.debug('Entering placed().');
      const stored = entryAt(p.dn);
      ldap.entries.delete(ldap.normalizeDn(p.dn));
      p.dn = rdn + ',' + usersDn;
      p.rdn = rdn.split('=')[1];
      stored.dn = p.dn;
      ldap.entries.set(ldap.normalizeDn(p.dn), stored);
      // The UUID index still names the DN this entry left, and a later
      // modify treats the new DN as a second holder and does not retarget
      // it. A rename would have marked the index dirty; this move is not one.
      ldap.noteEntryRelocated();
      must(await replace(p.dn, 'description', 'placed'), 'describe');
      log.debug('Leaving placed().');
    };
    const askKdc = async function (username) {
      log.debug('Entering askKdc().');
      const reply = await kdc.handleMessage(msgs.encKdcReq({
        msgType: msgs.MSG_TYPE.AS_REQ, padata: [], reqBody: {
          kdcOptions: [msgs.KDC_OPTION.FORWARDABLE],
          cname: { type: msgs.NAME_TYPE.PRINCIPAL, name: [username] },
          realm: principals.REALM,
          sname: { type: msgs.NAME_TYPE.SRV_INST,
                   name: ['krbtgt', principals.REALM] },
          till: new Date(Date.now() + 3600000), nonce: 424242,
          etypes: [kcrypto.etypeByName('aes256-cts-hmac-sha1-96').id] } }));
      const seen = msgs.identify(reply);
      log.debug('Leaving askKdc().');
      return seen && seen.applicationNumber === msgs.APPLICATION.AS_REP
        ? 'as-rep' : msgs.readKrbError(reply).errorCode;
    };
    // The refresh token is encrypted: its register row says how it stands.
    const refreshLives = function (p) {
      log.debug('Entering refreshLives().');
      const rows = stats.tokenList().filter(function (row) {
        return row.sessionId === p.signed.sid &&
          /refresh/i.test(String(row.typ || row.kind || row.use || row.type));
      });
      log.debug('Leaving refreshLives().');
      return !rows.length || rows.some(function (row) {
        return !/revoked/.test(String(row.state));
      });
    };
    // What is left of what they held.
    const left = function (p) {
      log.debug('Entering left().');
      const out = [];
      if (!p.conn.closed) { out.push('ldap'); }
      if (authn.sessionById(p.signed.sid)) { out.push('session'); }
      if (!stats.isRevoked(partOf(p.signed.access).jti)) {
        out.push('access');
      }
      if (refreshLives(p)) {
        out.push('refresh');
      }
      p.tickets.forEach(function (name) {
        if (!principals.signedOutAt([name], principals.REALM)) {
          out.push('kerberos:' + name);
        }
      });
      if (revocation.isLive(p.grant)) { out.push('gnap'); }
      log.debug('Leaving left().');
      return out;
    };
    // Until nothing is left of theirs, or for 5 s; what is left is said.
    const ended = async function (p) {
      log.debug('Entering ended().');
      for (let i = 0; i < 100 && left(p).length; i += 1) {
        await new Promise(function (r) { setTimeout(r, 50); });
      }
      log.debug('Leaving ended().');
      return left(p);
    };
    const KINDS = 6;
    const keeps = async function (p, what) {
      log.debug('Entering keeps().');
      await new Promise(function (r) { setTimeout(r, 250); });
      note(left(p).length >= KINDS, what, 'holds ' + left(p).join(' '));
      log.debug('Leaving keeps().');
    };
    const LOCK = '000001010000Z';
    const disabled = function (name) {
      log.debug('Entering disabled().');
      const a = adminActions.usersAction({ action: 'disable', user: name,
        reason: 'ended_by_entry' }, { via: 'api', actor: 'ee' });
      if (!a.ok) {
        throw new Error(JSON.stringify(a));
      }
      log.debug('Leaving disabled().');
    };
    const WAYS = {
      'disabled over LDAP': async function (p) {
        must(await replace(p.dn, 'pwdAccountLockedTime', LOCK), 'lock');
      },
      'console, the first uid': async function (p) {
        disabled(p.uids[0]);
      },
      'console, the RDN value': async function (p) {
        disabled(p.rdn);
      },
      'console, another case': async function (p) {
        disabled(p.uids[0].replace('x', 'X'));
      },
      'disabled by SCIM': async function (p) {
        const entry = entryAt(p.dn);
        const a = JSON.parse(JSON.stringify(entry.attributes));
        a.pwdaccountlockedtime = [LOCK];
        const w = ldap.writePerson(p.dn, a, {});
        if (!w || w.ok === false) {
          throw new Error(JSON.stringify(w));
        }
      },
      'deleted over LDAP': async function (p) {
        must(await admin.ask('del', p.dn), 'del');
      },
      'deleted by SCIM': async function (p) {
        const d = ldap.deletePerson(p.uuid, { door: 'a SCIM DELETE' });
        if (!d.ok) {
          throw new Error(JSON.stringify(d));
        }
      },
      'signed out by the first uid': async function (p) {
        logout.terminate(stats.personKeyOf(p.uids[0]), [], {});
      },
      'signed out by the RDN value': async function (p) {
        logout.terminate(stats.personKeyOf(p.rdn), [], {});
      },
      'signed out by subject': async function (p) {
        logout.terminate(stats.personKeyOf('urn:uuid:' + p.uuid), [], {});
      },
      'signed out in another case': async function (p) {
        logout.terminate(p.uids[0].replace('x', 'X'), [], {});
      }
    };
    // Every way for one shape; for the others, one of each kind of door.
    const EACH = ['disabled over LDAP', 'deleted over LDAP',
                  'signed out by the RDN value'];
    const beside = await make('plain');
    for (const shape of Object.keys(SHAPES)) {
      for (const way of shape === 'cn RDN' ? Object.keys(WAYS) : EACH) {
        const p = await make(shape);
        const before = left(p);
        await WAYS[way](p);
        const after = await ended(p);
        note(before.length >= KINDS && after.length === 0,
             'A. ' + shape + ', ' + way + ': everything they held ended',
             'held ' + before.join(' ') + '; left ' +
             (after.join(' ') || 'nothing'));
        p.conn.end();
      }
    }
    await keeps(beside, 'A. and somebody else keeps everything');

    // --- B. namesakes -------------------------------------------------------
    // An entry named `cn=` a value that is another one's `uid`. No door makes
    // one, so it is put there as a store written before would hold it.
    const namesakeOf = async function (p) {
      log.debug('Entering namesakeOf().');
      const made = await make('namesake', { rdn: 'cn=' + p.rdn + '6',
                                            uid: [p.rdn + '6'] });
      await placed(made, 'cn=' + p.rdn);
      log.debug('Leaving namesakeOf().');
      return made;
    };
    const second = await make('plain');
    const first = await namesakeOf(second);
    must(await replace(second.dn, 'pwdAccountLockedTime', LOCK), 'lock');
    note((await ended(second)).length === 0, 'B. the one named by uid, ' +
         'disabled: ended', left(second).join(' '));
    await keeps(first, 'B. and the one with that cn keeps everything');
    const fourth = await make('plain');
    const third = await namesakeOf(fourth);
    must(await replace(third.dn, 'pwdAccountLockedTime', LOCK), 'lock');
    note((await ended(third)).length === 0, 'B. the one with that cn, ' +
         'disabled: ended', left(third).join(' '));
    await keeps(fourth, 'B. and the one named by uid keeps everything');
    const role = 'ee-role-' + process.pid;
    const written = roles.write(role, { users: [fourth.uids[0]] });
    note(written && written.ok !== false && holds(role, fourth.uids[0]),
         'B. (that one is given a role)', JSON.stringify(written));
    must(await admin.ask('del', third.dn), 'del');
    await keeps(fourth, 'B. the one with that cn, deleted: the other keeps ' +
                'everything');
    note(holds(role, fourth.uids[0]), 'B. and their role');

    // --- C. made again ------------------------------------------------------
    const gone = await make('cn RDN');
    roles.write(role, { users: [gone.uids[0]] });
    must(await admin.ask('del', gone.dn), 'del');
    const again = await make('again', { rdn: 'uid=' + gone.uids[0],
                                        uid: [gone.uids[0]] });
    note(!holds(role, again.uids[0]), 'C. made again under the uid: the ' +
         'role given by that name is not theirs',
         JSON.stringify((roles.read(role) || {}).users));
    note(gone.conn.closed && !authn.sessionById(gone.signed.sid),
         'C. what the first one held ended', left(gone).join(' '));
    await new Promise(function (r) { setTimeout(r, 250); });
    note(!again.conn.closed && !!authn.sessionById(again.signed.sid) &&
         !stats.isRevoked(partOf(again.signed.access).jti),
         'C. and what the second one holds did not', left(again).join(' '));

    // --- D. a request worker ------------------------------------------------
    const atWork = await make('cn RDN');
    const sent = [];
    ldap.setConnectionMirror(ldap.connectionSnapshot());
    ldap.setRemoteDropper(function (key, holder) {
      sent.push({ key: key, holder: holder });
    });
    const dropped = ldap.dropConnectionsFor(atWork.rdn);
    const listed = ldap.boundConnectionsOf(atWork.rdn).length;
    ldap.setConnectionMirror(null);
    ldap.setRemoteDropper(null);
    note(dropped.length === 1 && listed === 0 && sent.length === 1 &&
         sent[0].key === atWork.uids[0] &&
         sent[0].holder.uuids.indexOf(atWork.uuid) >= 0,
         'D. a worker asked by the RDN value finds the connection and sends ' +
         'who it is', dropped.length + ' ' + listed + ' ' +
         JSON.stringify(sent));
    pool.closeDirectoryConnections(encodeURIComponent(
      JSON.stringify(sent[0].holder)));
    note(await closed(atWork.conn), 'D. and the front process closes it');
    const plain = await make('plain');
    pool.closeDirectoryConnections(encodeURIComponent(plain.uids[0]));
    note(await closed(plain.conn), 'D. a bare name is read too');

    // --- E. another node ----------------------------------------------------
    const NODE = 'aaaaaaaa-0000-4000-8000-000000000001';
    const OTHER = 'bbbbbbbb-0000-4000-8000-000000000002';
    const snapshot = function () {
      log.debug('Entering snapshot().');
      log.debug('Leaving snapshot().');
      return { ageMs: 0, state: { available: true, now: Date.now(),
        nodes: [NODE, OTHER].map(function (id) {
          return { nodeId: id, expiresAt: Date.now() + 60000, leftAt: 0 };
        }) } };
    };
    clusterConnections.reset({ cluster: {
      isActiveActive: function () { return true; },
      enabled: function () { return true; },
      nodeId: function () { return NODE; },
      status: function () { return { name: 'node-a' }; },
      snapshot: snapshot,
      state: function () { return Promise.resolve(snapshot().state); }
    } });
    const signOuts = realms.handleFor(clusterConnections.SIGNOUTS_HANDLE);
    const table = realms.handleFor(clusterConnections.CONNECTIONS_HANDLE);
    const there = await make('cn RDN');
    const alike = await make('plain');
    table.restore('', OTHER, { node: OTHER, name: 'node-b', at: Date.now(),
      rows: [there, alike].map(function (p, i) {
        return { id: '10.0.0.9:5000' + i, dn: p.dn, uuid: p.uuid,
                 key: p.uids[0], secure: false, port: 389,
                 boundAt: Date.now() };
      }) });
    const told = ldap.dropConnectionsFor(there.rdn);
    const row = signOuts.read('', there.uids[0]);
    note(told.some(function (one) { return one.remote; }) && row.present &&
         row.value.holder.uuids.indexOf(there.uuid) >= 0 &&
         row.value.holder.names.indexOf(there.rdn) >= 0,
         'E. a sign-out here by the RDN value instructs the other node, by ' +
         'the name every version reads and by the entry',
         JSON.stringify(row));
    note(ldap.boundConnectionsOf(there.rdn).length === 0 &&
         ldap.boundConnectionsOf(alike.uids[0]).some(function (one) {
           return one.remote;
         }), 'E. that person\'s row there is reported once, and somebody ' +
         'else\'s stays listed');
    const mine = await make('cn RDN');
    signOuts.restore('', mine.rdn, { key: mine.rdn, at: Date.now(),
      node: OTHER, nonce: 'ee-1',
      holder: { key: mine.rdn, uuids: [mine.uuid], names: [mine.rdn] } });
    note(await closed(mine.conn),
         'E. an instruction that names the entry closes its connection');
    const older = await make('cn RDN');
    signOuts.restore('', older.uids[0], { key: older.uids[0],
      at: Date.now(), node: OTHER, nonce: 'ee-2' });
    note(await closed(older.conn),
         'E. and one of an older node, that has the name alone');
    note(!alike.conn.closed, 'E. somebody else keeps theirs');
    clusterConnections.reset();

    // --- F. an entry named by a credential attribute ------------------------
    const odd = await make('plain');
    const stored = entryAt(odd.dn);
    const oddDn = 'userPassword=' + NAMED + ',' + usersDn;
    note(ldap.usernameOfEntry({ dn: oddDn,
      attributes: stored.attributes }) === odd.uids[0] &&
         ldap.usernameOfEntry({ dn: 'userPassword=' + NAMED + '+cn=ann,' +
           usersDn, attributes: {} }) === 'ann' &&
         ldap.usernameOfEntry({ dn: oddDn, attributes: {} }) === '',
         'F. the username is the uid, or else what the rest of the name says');
    const rowsBefore = audit.list().length;
    await placed(odd, 'userPassword=' + NAMED);
    must(await replace(oddDn, 'pwdAccountLockedTime', LOCK), 'lock');
    note(await closed(odd.conn), 'F. disabled: the connection is closed');
    must(await replace(oddDn, 'pwdAccountLockedTime', null), 'unlock');
    const granted = adminRbac.grant(odd.uids[0], 'read', { via: 'test' });
    const revoked = adminRbac.revoke(odd.uids[0], 'read', { via: 'test' });
    note(granted.ok && revoked.ok, 'F. a console role given and taken away',
         JSON.stringify([granted.message, revoked.message]).split(NAMED)
           .join('(the value)'));
    must(await admin.ask('del', oddDn), 'del');
    await new Promise(function (r) { setTimeout(r, 250); });
    const rows = audit.list().filter(function (event) {
      return JSON.stringify(event).indexOf(NAMED) >= 0;
    });
    const lines = logged.join('').split('\n').filter(function (line) {
      return line.indexOf(NAMED) >= 0;
    });
    note(audit.list().length > rowsBefore && rows.length === 0 &&
         lines.length === 0, 'F. no audit row and no log line has the value',
         rows.concat(lines).map(function (one) {
           return (typeof one === 'string' ? one : JSON.stringify(one))
             .split(NAMED).join('(the value)').slice(0, 400);
         }).join(' | '));
  } catch (e) {
    log.debug('Caught in inTheChild(): ' + ((e && e.message) || e));
    note(false, 'the child finished', String((e && e.stack) || e)
      .split(PASSWORD).join('…').split(NAMED).join('…'));
  }
  fs.writeFileSync(process.env.EE_REPORT, JSON.stringify(findings));
  log.debug('Leaving inTheChild().');
  process.exit(0);
}

function aChild(t, mode) {
  log.debug('Entering aChild(). ' + mode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ended-by-entry-'));
  const report = path.join(dir, 'findings.json');
  const kek = path.join(dir, 'kek');
  fs.writeFileSync(kek, require('crypto').randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  const ran = childProcess.spawnSync(process.execPath, ['-e',
    'require(' + JSON.stringify(__filename) + ').inTheChild()'], {
    env: Object.assign(env, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'info',
      STS_MODE: mode, LDAP_PORT: '0', LDAPS_PORT: '0',
      STS_HOST: '127.0.0.1', EE_REPORT: report }, mode !== 'product' ? {} : {
      STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true',
      STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true',
      STS_ADMIN_LOG_BOOTSTRAP_PASSWORD: 'true',
      STS_OAUTH2_ALLOW_CONFIDENTIAL_WITHOUT_PKCE: 'true',
      KRB5_ALLOW_SHA1_ENCTYPES: 'true',
      STS_CRYPTO_ALLOW_LEGACY_HASHES: 'true',
      STS_SECURITY_ALLOW_UNSCOPED_PEOPLE: 'true',
      STS_ADMIN_ALLOW_DEFAULT_USERNAME: 'true',
      KRB5_KRBTGT_PASSWORD: 'ee-' +
        require('crypto').randomBytes(12).toString('hex'),
      STS_KEYS_SOURCE: 'persisted', STS_KEYS_KEK_PROVIDER: 'file',
      STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true', STS_KEYS_KEK_FILE: kek }),
    encoding: 'utf8', timeout: 580000, cwd: ROOT });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(report, 'utf8'));
  } catch (e) {
    log.debug('Caught in aChild(): ' + e.message);
  }
  fs.rmSync(dir, { recursive: true, force: true });
  t.check(findings.length > 0, mode + ': the child reported',
          'exit ' + ran.status + ' ' + String(ran.stderr || '').slice(-900) +
          String(ran.stdout || '').slice(-600));
  findings.forEach(function (one) {
    t.check(one.ok, mode + ': ' + one.what, one.detail);
  });
  log.debug('Leaving aChild().');
}

function run(t) {
  log.debug('Entering run().');
  aChild(t, 'development');
  aChild(t, 'product');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'ended_by_entry',
  describe: 'disabling, deleting or signing out a person ends everything ' +
            'they hold, whichever of their names each thing is filed under, ' +
            'and nothing of anybody else\'s',
  run: run,
  inTheChild: inTheChild
};
