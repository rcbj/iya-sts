// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_shared_counters.js
//
// ===========================================================================
// REQUESTS THAT HAVE NOTHING TO DO WITH EACH OTHER WRITE NO KEY IN COMMON
// (ASVS 5.0.0 2.3.3, #1590).
//
// A write on a key another open unit wrote makes the second operation depend
// on the first: its answer waits, and it is rolled back with it. A counter
// that every request writes therefore tied every request in flight to every
// other. In a CHILD PROCESS with the whole stack on a loopback port:
//
//   A  two requests of one client, of each kind, share no key of their units
//   B  a request of a client that fails with a 500 while another of the same
//      client is in flight leaves that one alone: 201, and at once
//   D  DIFFERENT PEOPLE AT ONE APPLICATION share none either, over a real
//      store (the directory's entries are units' keys only there): SCIM,
//      WS-Trust, SAML, CIBA, the device grant, GNAP, OpenID4VCI, a
//      KDC's two exchanges and an LDAP add
//   E  a use of a row falls with the operation that is creating the row,
//      and is otherwise nobody's
//   C  CONCURRENCY: twenty in flight at once, every other one failing: every
//      one of the rest is answered as it would have been alone
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const crypto = require('crypto');
const http = require('http');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const HttpStatus = require('../common/http_status');
const log = require('bunyan').createLogger({ name: 'unit_shared_counters',
  level: process.env.LOG_LEVEL || 'info' });

const CLIENT = 'client_id=shared&client_secret=x';
const PAR = CLIENT + '&response_type=code&scope=openid&redirect_uri=' +
  encodeURIComponent('https://client.example/cb') + '&code_challenge=' +
  'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256';
// The child's, once the stack is loaded.
let realms = null;
const ASSERTIONS = { one: 7, people: 11 };

function post(port, path, body, type) {
  log.debug("Entering post(). " + path);
  log.debug("Leaving post().");
  return new Promise(function (resolve, reject) {
    const req = http.request({ port: port, host: '127.0.0.1', path: path,
      method: 'POST', headers: { 'content-type': type ||
        'application/x-www-form-urlencoded' } }, function (res) {
      res.resume();
      res.on('end', function () {
        resolve(res.statusCode);
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function noKeyInCommon(check, port, units) {
  log.debug("Entering noKeyInCommon().");
  const kinds = {
    token: ['/oauth2/token', CLIENT + '&grant_type=client_credentials' +
            '&scope=a', null, HttpStatus.OK],
    par: ['/oauth2/par', PAR, null, HttpStatus.CREATED],
    introspect: ['/oauth2/introspect', CLIENT + '&token=abc', null,
                 HttpStatus.OK],
    revoke: ['/oauth2/revoke', CLIENT + '&token=abc', null, HttpStatus.OK],
    register: ['/oauth2/register', JSON.stringify({ client_name: 'shared',
      redirect_uris: ['https://client.example/cb'] }), 'application/json',
               HttpStatus.CREATED]
  };
  for (const kind of Object.keys(kinds)) {
    const ask = async function () {
      const from = units.length;
      const status = await post(port, kinds[kind][0], kinds[kind][1],
                                kinds[kind][2]);
      const ids = new Set();
      units.slice(from).forEach(function (unit) {
        unit.ids.forEach(function (_at, id) {
          ids.add(id);
        });
      });
      return { status: status, ids: ids };
    };
    // What the first request of a process builds is everybody's.
    await ask();
    const one = await ask();
    const two = await ask();
    const common = Array.from(one.ids).filter(function (id) {
      return two.ids.has(id);
    });
    check(one.status === kinds[kind][3] && two.status === kinds[kind][3] &&
          !common.length, 'A. two ' + kind + ' requests of one client ' +
          'write no key in common', one.status + ' ' + two.status + ' ' +
          JSON.stringify(common));
  }
  log.debug("Leaving noKeyInCommon().");
}

async function oneFails(check, port, gate) {
  log.debug("Entering oneFails().");
  const began = new Promise(function (resolve) {
    gate.began = resolve;
  });
  const held = new Promise(function (resolve) {
    gate.open = resolve;
  });
  gate.held = held;
  const failing = post(port, '/unit-shared-counters/fail', '');
  await began;
  const other = post(port, '/oauth2/par', PAR);
  const early = await Promise.race([other, new Promise(function (resolve) {
    setTimeout(resolve, 1000, 'waiting');
  })]);
  gate.open();
  const statuses = [await failing, await other];
  check(early === HttpStatus.CREATED &&
        statuses[0] === HttpStatus.INTERNAL_SERVER_ERROR &&
        statuses[1] === HttpStatus.CREATED, 'B. a request that fails ' +
        'neither holds nor fails another of the same client',
        early + ' / ' + statuses.join(' '));
  gate.began = null;
  gate.held = null;
  const all = await Promise.all(Array.from({ length: 20 },
                                           function (_none, i) {
    return i % 2 ? post(port, '/unit-shared-counters/fail', '')
      : post(port, '/oauth2/par', PAR);
  }));
  check(all.every(function (status, i) {
    return status === (i % 2 ? HttpStatus.INTERNAL_SERVER_ERROR
      : HttpStatus.CREATED);
  }), 'C. of twenty at once, the ten that fail take none of the others ' +
      'with them', all.join(' '));
  log.debug("Leaving oneFails().");
}

// D: each `ask(n)` is one request, or one whole sign-in, of person `n`. Two
// warm the process up, the next two are compared. The keys are those of
// every unit opened while it ran.
async function differentPeople(check, units, families) {
  log.debug("Entering differentPeople().");
  for (const family of Object.keys(families)) {
    const seen = async function (n) {
      const from = units.length;
      const answer = await families[family](n);
      const ids = new Set();
      units.slice(from).forEach(function (unit) {
        unit.ids.forEach(function (_at, id) {
          ids.add(id);
        });
      });
      return { answer: answer, ids: ids, units: units.length - from };
    };
    await seen(1);
    await seen(2);
    const one = await seen(3);
    const two = await seen(4);
    const common = Array.from(one.ids).filter(function (id) {
      return two.ids.has(id);
    });
    check(one.answer === true && two.answer === true && one.units &&
          !common.length, 'D. ' + family + ': two people at one ' +
          'application write no key in common', JSON.stringify(
            [one.answer, two.answer, one.units, one.ids.size,
             common.map(function (id) {
               return id.replace(/\0/g, ' ');
             })]));
  }
  log.debug("Leaving differentPeople().");
}

// E: a use of a row another operation is creating falls with it.
function usesOfARow(check, writeScope) {
  log.debug("Entering usesOfARow().");
  const rows = realms.map({ persist: ROWS });
  const id = [ROWS, 'default', 'a'].join('\0');
  const use = function (at) {
    return writeScope.touch('m', id, function () {
      rows.set('a', { at: at });
    });
  };
  realms.run(realms.DEFAULT_REALM, function () {
    const making = writeScope.begin('the making');
    writeScope.run(making, function () {
      rows.set('a', { at: 1 });
    });
    const using = writeScope.begin('a use');
    const apart = writeScope.run(using, function () {
      return use(2);
    });
    writeScope.end(making, 'abort', 'the test');
    const gone = !rows.get('a');
    writeScope.independent(function () {
      rows.set('a', { at: 3 });
    });
    const failing = writeScope.begin('a use that fails');
    const alone = writeScope.run(failing, function () {
      return use(4);
    });
    writeScope.end(failing, 'abort', 'the test');
    check(apart === false && gone && alone === true &&
          rows.get('a').at === 4, 'E. a use of a row an open operation is ' +
          'creating falls with it; a use of a stored one is nobody\'s',
          JSON.stringify([apart, gone, alone, rows.get('a')]));
  });
  log.debug("Leaving usesOfARow().");
}

const SP = 'urn:unit-shared:sp';
// E's store, this test's own.
const ROWS = 'unit_shared_counters.rows';
const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';

function soapIssue(assertion) {
  log.debug("Entering soapIssue().");
  log.debug("Leaving soapIssue().");
  return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
    'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
    'wssecurity-secext-1.0.xsd"><s:Header><wsse:Security>' + assertion +
    '</wsse:Security></s:Header><s:Body><wst:RequestSecurityToken ' +
    'xmlns:wst="' + WST + '"><wst:RequestType>' + WST + '/Issue' +
    '</wst:RequestType><wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.' +
    'org/ws/2004/09/policy"><wsa:EndpointReference xmlns:wsa="http://www.' +
    'w3.org/2005/08/addressing"><wsa:Address>https://rp.unit-shared.test' +
    '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>' +
    '</wst:RequestSecurityToken></s:Body></s:Envelope>';
}

// One person's SAML sign-in, to the Response.
async function samlSignIn(port, name) {
  log.debug("Entering samlSignIn().");
  const screen = require('./tools/authn_screen');
  const jar = {};
  const xml = '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:' +
    '2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
    'ID="_us' + crypto.randomBytes(8).toString('hex') + '" Version="2.0" ' +
    'IssueInstant="' + new Date().toISOString() + '" AssertionConsumer' +
    'ServiceURL="https://sp.unit-shared.test/acs"><saml:Issuer>' + SP +
    '</saml:Issuer></samlp:AuthnRequest>';
  let r = await screen.call({ port: port, jar: jar, method: 'GET',
    path: '/saml2/sso?SAMLRequest=' + encodeURIComponent(
      zlib.deflateRawSync(Buffer.from(xml)).toString('base64')) });
  for (let hop = 0; hop < 6 && r.headers.location; hop += 1) {
    const at = String(r.headers.location);
    r = /[?&#]authn=/.test(at)
      ? await screen.submit({ port: port, jar: jar, at: at,
          fields: { action: 'login', username: name, password: 'x' } })
      : await screen.call({ port: port, jar: jar, method: 'GET', path: at });
  }
  log.debug("Leaving samlSignIn().");
  return /name="SAMLResponse"/.test(r.text) || r.status + ' ' + r.text;
}

async function ldapAdd(ldap, ldapPort, name) {
  log.debug("Entering ldapAdd().");
  const client = require('ldapjs').createClient({
    url: 'ldap://127.0.0.1:' + ldapPort });
  const did = function (method) {
    const args = Array.prototype.slice.call(arguments, 1);
    return new Promise(function (resolve, reject) {
      client[method].apply(client, args.concat(function (e) {
        if (e) {
          reject(e);
        } else {
          resolve();
        }
      }));
    });
  };
  await did('bind', 'uid=us-admin,' + ldap.usersDn(), 'x');
  await did('add', 'uid=' + name + ',' + ldap.usersDn(), {
    objectClass: ['inetOrgPerson'], uid: name, cn: name, sn: name });
  client.destroy();
  log.debug("Leaving ldapAdd().");
  return true;
}

// The families of D, over the stack this child runs.
async function familiesOf(port, ldapPort) {
  log.debug("Entering familiesOf().");
  const screen = require('./tools/authn_screen');
  const ldap = require('../ldap/ldap_server');
  const saml2 = require('../saml/saml2');
  const wire = require('./protocol/krb5_wire.js');
  const kdc = require('../kerberos/krb5_kdc.js');
  const principals = require('../kerberos/krb5_principals.js');
  const applications = require('../common/applications');
  const gnap = require('./protocol/gnap_client.js');
  const config = require('../common/config');
  const kit = await require('./wallet_kit').boot();
  for (let n = 1; n <= 4; n += 1) {
    ldap.createUser('us-person' + n, { invent: false });
  }
  ldap.createUser('us-admin', { invent: false });
  const base = 'http://127.0.0.1:' + port;
  const inproc = { label: 'in-process', send: kdc.handleMessage };
  const tgts = {};
  const asked = async function (path, type, body, headers) {
    const r = await screen.call({ port: port, jar: {}, method: 'POST',
      path: path, body: body,
      headers: Object.assign({ 'content-type': type }, headers || {}) });
    return r.status < HttpStatus.BAD_REQUEST || r.status + ' ' + r.text;
  };
  const FORM = 'application/x-www-form-urlencoded';
  const gnapKey = new gnap.Client({ key: gnap.newKey('ES256', 'us-gnap') });
  applications.createApplication({ identifier: 'shared',
    kinds: ['oauth2-client', 'oidc-relying-party'],
    protocols: ['oauth2', 'oidc'],
    fields: { oauthClientSecret: 'x',
              oauthBackchannelTokenDeliveryMode: 'poll' } });
  applications.createApplication({ identifier: 'us-rs',
    kind: 'gnap-resource-server', protocols: ['gnap'],
    fields: { gnapResourceServerUri: 'https://rs.unit-shared.test/api' } });
  applications.createApplication({ identifier: 'us-gnap',
    kind: 'gnap-client', protocols: ['gnap'],
    fields: { gnapKey: JSON.stringify(gnapKey.keyObject()),
              gnapFinishUri: ['https://client.unit-shared.test/f'] } });
  log.debug("Leaving familiesOf().");
  return {
    'SCIM': function (n) {
      return asked('/scim/v2/Users', 'application/scim+json',
        JSON.stringify({ schemas: [
          'urn:ietf:params:scim:schemas:core:2.0:User'],
                         userName: 'us-scim' + n }),
        { authorization: 'Basic ' +
            Buffer.from('us-admin:x').toString('base64') });
    },
    'WS-Trust': function (n) {
      // Named at the request's base, as WS-Trust holds an assertion's
      // Issuer to this service's name there before it reads the assertion.
      return asked('/sts', 'application/soap+xml',
        soapIssue(saml2.buildSamlAssertion('us-person' + n, base + '/sts',
          5, { issuer: require('../common/issuer_names').issuer(base) })));
    },
    'SAML 2.0': function (n) {
      return samlSignIn(port, 'us-person' + n);
    },
    'CIBA': function (n) {
      return asked('/oauth2/bc-authorize', FORM, CLIENT + '&scope=openid' +
                   '&login_hint=us-person' + n);
    },
    'the device grant': function () {
      return asked('/oauth2/device_authorization', FORM, CLIENT +
                   '&scope=openid');
    },
    'GNAP': async function () {
      const r = await gnapKey.send('POST', base + '/gnap', { json: {
        client: { key: gnapKey.keyObject() },
        access_token: { access: [{ type: 'us-read',
          actions: ['read'],
          locations: ['https://rs.unit-shared.test/api'] }] },
        interact: { start: ['redirect'] } } });
      return r.status === HttpStatus.OK || r.status + ' ' + r.text;
    },
    'OpenID4VCI': async function (n) {
      const got = await kit.issue('us-person' + n, kit.holderKey());
      return !!got.credential || got.error;
    },
    'a KDC\'s AS exchange': async function (n) {
      const got = await wire.asExchange(inproc, principals.REALM,
        'us-person' + n, { password: config.value('krb5.userPassword') });
      tgts[n] = got.tgt;
      return !!got.tgt || JSON.stringify(got.second || got.first);
    },
    'a KDC\'s TGS exchange': async function (n) {
      const got = await wire.tgsExchange(inproc, tgts[n], { type: 2,
        name: ['HTTP', 'us.example.com'] }, principals.REALM);
      return !!got.ok || JSON.stringify(got.error);
    },
    'an LDAP add': function (n) {
      return ldapAdd(ldap, ldapPort, 'us-ldap' + n);
    }
  };
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    require('../persistence/persistence_minted');
    const writeScope = require('../persistence/write_scope');
    realms = require('../common/realms');
    const units = [];
    const begin = writeScope.begin;
    writeScope.begin = function (name, parent) {
      const unit = begin(name, parent);
      units.push(unit);
      return unit;
    };
    const app = require('../common/app');
    require('../common/protocol_stack');
    const par = require('../oauth-oidc/par');
    const gate = { began: null, held: null, open: null };
    app.post('/unit-shared-counters/fail', async function (_req, res) {
      par.push({ clientId: 'shared', params: { state: 'fails' } });
      if (gate.began) {
        gate.began();
      }
      await (gate.held || new Promise(function (resolve) {
        setTimeout(resolve, 20);
      }));
      // error-code: none — the failure this test makes.
      res.status(HttpStatus.INTERNAL_SERVER_ERROR).end();
    });
    const server = http.createServer(app);
    await new Promise(function (resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;
    if (process.env.UNIT_SHARED_COUNTERS_CHILD === 'people') {
      const config = require('../common/config');
      config.setOverride('oauth2.ciba', true);
      config.setOverride('oauth2.deviceAuthorization', true);
      await require('../persistence/persistence').start();
      const ready = await require('../ldap/ldap_server').listen().whenReady;
      await differentPeople(check, units, await familiesOf(port, ready.port));
      usesOfARow(check, writeScope);
    } else {
      await noKeyInCommon(check, port, units);
      await oneFails(check, port, gate);
    }
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  ['one', 'people'].forEach(function (which) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-usc-'));
    const child = childProcess.spawnSync(process.execPath, [__filename], {
      env: Object.assign({}, process.env, which === 'people'
        ? { STS_PERSISTENCE_MODE: 'ldif', STS_PERSISTENCE_DATA_DIR: dir,
            STS_PERSISTENCE_WRITE_DELAY: '0', LDAP_PORT: '0',
            LDAPS_PORT: '0' }
        : {}, { UNIT_SHARED_COUNTERS_CHILD: which }),
      encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
    fs.rmSync(dir, { recursive: true, force: true });
    const line = /RESULT (.*)/.exec(child.stdout || '');
    const rows = line ? JSON.parse(line[1]) : [];
    rows.forEach(function (row) {
      t.check(row.ok, row.what, row.detail);
    });
    t.equal(rows.length, ASSERTIONS[which],
            'every assertion of the child ran (' + which + ')');
    if (!rows.length) {
      t.log.info(String(child.stderr || child.stdout).slice(-2000));
    }
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_shared_counters',
  describe: 'requests that have nothing to do with each other write no key ' +
            'in common (#1590), so one that fails neither holds nor rolls ' +
            'back another',
  run: run
};

if (process.env.UNIT_SHARED_COUNTERS_CHILD) {
  childMain();
}
