// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: mgmt-api-vectors.js
//
// ---------------------------------------------------------------------------
// `/admin-api` AS NODE ANSWERS IT, FOR `sts-mgmt-api` (#444, phase 4, the
// `mgmtapi` slice). `crypto-vectors.js` writes what this builds to
// `mgmt-api-node.json`; `rust/crates/sts-mgmt-api/tests/mgmt_api_vectors.rs`
// sends every request to the Rust router and holds its answer to Node's.
//
// The whole stack is loaded and served IN PROCESS on an ephemeral port, as
// the in-process tests serve it, with access tokens minted as the token
// endpoint mints them (and a few made by hand, each wrong in one way). Every
// request is recorded with its status, the headers a caller reads, the body
// and the error code it was marked with, which is recorded and never sent.
//
// What the gate and the setup operations read outside sts-core — a token's
// roles, a client's declarations, a realm's kid and listeners, the console's
// totals — is recorded too, as the answers the Rust test's ports give.
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'mgmt-api-vectors',
  level: process.env.STS_LOG_LEVEL || 'info' });

const SCOPES = ['admin:read', 'admin:write', 'admin:security',
                'admin:console', 'device:compliance', 'owner:read',
                'owner:write'];

/**
 * Builds the vector set.
 *
 * @param {string} ROOT - the repository root
 * @returns {Promise<any>} the set
 */
async function build(ROOT) {
  log.debug("Entering build().");
  const req = function (rel) {
    return require(path.join(ROOT, rel));
  };
  req('common/protocol_stack');
  const app = req('common/app');
  const config = req('common/config');
  const realms = req('common/realms');
  const helpers = req('common/helpers');
  const errorCodes = req('common/error_codes');
  const rolePermissions = req('common/role_permissions');
  const scopePolicy = req('common/scope_policy');
  const applications = req('common/applications');
  const mtls = req('oauth-oidc/mtls');
  const adminScope = req('admin-ui/admin_scope');
  const admin = req('admin-ui/admin');
  const persistence = req('persistence/persistence');
  const version = req('common/version');
  const tables = require('./export-admin-api-tables.js').tables();

  const answers = [];
  const server = http.createServer(function (rq, rs) {
    rs.on('finish', function () {
      answers.push(errorCodes.codeOf(rs));
    });
    app(rq, rs);
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const base = 'http://127.0.0.1:' + port;
  const now = Math.floor(Date.now() / 1000);

  // Tokens, by name, and the claims each carries.
  const tokens = {};
  const claimsOf = {};
  const sign = function (name, claims, realmId, typ) {
    const realm = realms.get(realmId || realms.DEFAULT_ID);
    const token = realms.run(realm, function () {
      return helpers.signJwt(claims, {}, typ === null ? {}
        : { header: { typ: typ || 'at+jwt' } });
    });
    tokens[name] = token;
    claimsOf[name] = { claims: claims, realm: realmId || 'default' };
  };
  const good = function (extra) {
    return Object.assign({ iss: base, aud: base + '/admin-api',
      iat: now, exp: now + 3600, client_id: 'sts-api-client',
      sub: 'sts-api-client', scope: 'admin:read admin:write',
      jti: 'mgmt-' + Math.random().toString(36).slice(2) }, extra || {});
  };
  sign('service', good());
  sign('readOnly', good({ scope: 'admin:read' }));
  sign('expired', good({ exp: now - 60, iat: now - 3600 }));
  sign('idToken', good(), null, 'JWT');
  sign('otherIssuer', good({ iss: 'https://elsewhere.example' }));
  sign('otherAudience', good({ aud: 'https://elsewhere.example/api' }));
  sign('dpopBound', good({ cnf: { jkt: 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs' } }));
  sign('undeclared', good({ client_id: 'mgmt-undeclared-client',
                            sub: 'mgmt-undeclared-client' }));
  sign('nobody', good({ sub: 'mgmt-nobody-person', username: 'mgmt-nobody-person' }));
  sign('owner', good({ scope: 'owner:write' }));

  const call = function (method, url, token, body, extra) {
    return new Promise(function (resolve, reject) {
      const text = body === undefined ? null
        : (typeof body === 'string' ? body : JSON.stringify(body));
      const headers = Object.assign({ host: '127.0.0.1:' + port,
                                      accept: 'application/json' },
                                    extra || {});
      if (token) {
        headers.authorization = 'Bearer ' + token;
      }
      if (text !== null) {
        headers['content-type'] = headers['content-type'] ||
          'application/json';
        headers['content-length'] = Buffer.byteLength(text);
      }
      const r = http.request({ host: '127.0.0.1', port: port, path: url,
                               method: method, headers: headers },
      function (res) {
        let raw = '';
        res.setEncoding('utf8');
        res.on('data', function (d) {
          raw += d;
        });
        res.on('end', function () {
          setImmediate(function () {
            resolve({ status: res.statusCode, body: raw,
                      headers: {
                        'content-type': res.headers['content-type'] || null,
                        'cache-control': res.headers['cache-control'] || null,
                        'www-authenticate':
                          res.headers['www-authenticate'] || null
                      },
                      code: answers[answers.length - 1] || '' });
          });
        });
      });
      r.on('error', reject);
      if (text !== null) {
        r.write(text);
      }
      r.end();
    });
  };

  const cases = [];
  const ask = async function (name, method, url, tokenName, body, extra) {
    const sent = { name: name, method: method, url: url,
                   token: tokenName || null,
                   body: body === undefined ? null
                     : (typeof body === 'string' ? body
                       : JSON.stringify(body)),
                   headers: extra || {} };
    const got = await call(method, url, tokenName ? tokens[tokenName] : null,
                           body, extra);
    cases.push(Object.assign(sent, { answer: got }));
    return got;
  };

  // --- the gate's every refusal ----------------------------------------
  await ask('no token', 'GET', '/admin-api/config');
  await ask('not ours', 'GET', '/admin-api/config', null, undefined,
            { authorization: 'Bearer a.b.c' });
  await ask('expired', 'GET', '/admin-api/mode', 'expired');
  await ask('not at+jwt', 'GET', '/admin-api/mode', 'idToken');
  await ask('another issuer', 'GET', '/admin-api/mode', 'otherIssuer');
  await ask('another audience', 'GET', '/admin-api/mode', 'otherAudience');
  await ask('dpop-bound as bearer', 'GET', '/admin-api/mode', 'dpopBound');
  await ask('undeclared scope', 'GET', '/admin-api/mode', 'undeclared');
  await ask('withdrawn role', 'GET', '/admin-api/mode', 'nobody');
  await ask('policy refuses a write', 'POST', '/admin-api/config/set',
            'readOnly', { key: 'saml.organizationName', value: 'X' });
  await ask('security change', 'POST', '/admin-api/config/set', 'service',
            { key: 'admin.securityGroup', value: 'sec' });
  await ask('console operation without admin:console', 'GET',
            '/admin-api/console/operations', 'service');
  await ask('owner token', 'GET', '/admin-api/config', 'owner');
  // --- the reads ---------------------------------------------------------
  await ask('index', 'GET', '/admin-api', 'service');
  await ask('openapi', 'GET', '/admin-api/openapi.json', 'service');
  await ask('mode', 'GET', '/admin-api/mode', 'service');
  await ask('config', 'GET', '/admin-api/config', 'service');
  await ask('realms', 'GET', '/admin-api/realms', 'service');
  await ask('realms paged', 'GET', '/admin-api/realms?page=3&per=1',
            'service');
  // --- the server's prose in the caller's language (#543; #444, the
  // `apis5` slice): the console names the locale it negotiated, one tag
  // (admin-ui/web_runtime.ts), so each is asked as it sends it; a regional
  // tag falls back along its chain; English and no header answer English.
  for (const tag of ['sv', 'fr', 'zh-Hans', 'fr-CA', 'en']) {
    await ask('prose: mode in ' + tag, 'GET', '/admin-api/mode', 'service',
              undefined, { 'accept-language': tag });
    await ask('prose: config in ' + tag, 'GET', '/admin-api/config',
              'service', undefined, { 'accept-language': tag });
  }
  await ask('prose: realms in sv', 'GET', '/admin-api/realms', 'service',
            undefined, { 'accept-language': 'sv' });
  await ask('prose: the document stays English', 'GET',
            '/admin-api/openapi.json', 'service', undefined,
            { 'accept-language': 'sv' });
  // --- what a request may name and hold ----------------------------------
  await ask('unknown query name', 'GET', '/admin-api/config?x=1', 'service');
  await ask('query of the wrong type', 'GET', '/admin-api/realms?page=abc',
            'service');
  await ask('a header nobody defined', 'GET', '/admin-api/mode', 'service',
            undefined, { 'x-made-up': '1' });
  await ask('body member the model lacks', 'POST', '/admin-api/config/set',
            'service', { key: 'saml.organizationName', value: 'X', y: 1 });
  await ask('body member of the wrong type', 'POST', '/admin-api/config/set',
            'service', { key: 5, value: 'X' });
  await ask('body breaking a pattern', 'POST', '/admin-api/realms/create',
            'service', { id: 'Bad Id!' });
  await ask('malformed JSON', 'POST', '/admin-api/config/set', 'service',
            '{bad');
  // --- the configuration ---------------------------------------------------
  await ask('set', 'POST', '/admin-api/config/set', 'service',
            { key: 'saml.organizationName', value: 'Example Org' });
  await ask('set an unknown key', 'POST', '/admin-api/config/set', 'service',
            { key: 'no.such', value: '1' });
  await ask('set a restart-only key', 'POST', '/admin-api/config/set',
            'service', { key: 'global.port', value: '9' });
  await ask('set a value of the wrong type', 'POST', '/admin-api/config/set',
            'service', { key: 'oauth2.accessTokenTtlS', value: 'many' });
  await ask('set-many', 'POST', '/admin-api/config/set-many', 'service',
            { 'saml.organizationName': 'Org Two',
              'oauth2.accessTokenTtlS': '900' });
  await ask('set-many, nothing', 'POST', '/admin-api/config/set-many',
            'service', { 'no.such': '1' });
  await ask('set-many, one refused', 'POST', '/admin-api/config/set-many',
            'service', { 'saml.organizationName': 'Org Three',
                         'oauth2.accessTokenTtlS': 'many' });
  await ask('reset', 'POST', '/admin-api/config/reset', 'service',
            { key: 'saml.organizationName' });
  await ask('reset, nothing to reset', 'POST', '/admin-api/config/reset',
            'service', { key: 'saml.organizationName' });
  await ask('config after the writes', 'GET', '/admin-api/config', 'service');
  await ask('reset-all', 'POST', '/admin-api/config/reset-all', 'service',
            {});
  await ask('unknown config action', 'POST', '/admin-api/config/frob',
            'service', {});
  // --- the trust realms ----------------------------------------------------
  await ask('create a realm', 'POST', '/admin-api/realms/create', 'service',
            { id: 'acme', name: 'Acme' });
  await ask('create it again', 'POST', '/admin-api/realms/create', 'service',
            { id: 'acme' });
  await ask('update', 'POST', '/admin-api/realms/update', 'service',
            { id: 'acme', description: 'The Acme realm' });
  await ask('set on a realm', 'POST', '/admin-api/realms/set', 'service',
            { id: 'acme', key: 'saml.organizationName', value: 'Acme Inc' });
  await ask('unset on a realm', 'POST', '/admin-api/realms/unset', 'service',
            { id: 'acme', key: 'saml.organizationName' });
  await ask('unset what is not set', 'POST', '/admin-api/realms/unset',
            'service', { id: 'acme', key: 'saml.organizationName' });
  await ask('remove a realm nobody defined', 'POST',
            '/admin-api/realms/remove', 'service', { id: 'nope' });
  await ask('unknown realm action', 'POST', '/admin-api/realms/frob',
            'service', {});
  await ask('realms after the writes', 'GET', '/admin-api/realms',
            'service');
  // A realm's own token, under its prefix, and outside it.
  const realmBase = base + '/realm/acme';
  sign('realmToken', Object.assign(good({ iss: realmBase,
                                          aud: realmBase + '/admin-api' })),
       'acme');
  await ask('realm token in its realm', 'GET', '/realm/acme/admin-api/mode',
            'realmToken');
  await ask('realm token outside it', 'GET', '/admin-api/mode', 'realmToken');
  await ask('service token in a realm', 'GET',
            '/realm/acme/admin-api/config', 'service');
  await ask('set in a realm', 'POST', '/realm/acme/admin-api/config/set',
            'service', { key: 'saml.organizationName', value: 'Acme Org' });
  await ask('config in a realm', 'GET', '/realm/acme/admin-api/config',
            'service');
  await ask('realms in a realm', 'GET', '/realm/acme/admin-api/realms',
            'service');
  await ask('reset-all in a realm', 'POST',
            '/realm/acme/admin-api/config/reset-all', 'service', {});
  await ask('remove the realm from inside it', 'POST',
            '/realm/acme/admin-api/realms/remove', 'service', { id: 'acme' });
  // --- an answer its model refuses ----------------------------------------
  const realStatus = admin.dashboardJsonAsync;
  await ask('status', 'GET', '/admin-api/status', 'service');
  admin.dashboardJsonAsync = function (r) {
    return realStatus.call(admin, r).then(function (json) {
      return Object.assign({}, json, { bogus: true });
    });
  };
  await ask('an answer its model refuses', 'GET', '/admin-api/status',
            'service');
  admin.dashboardJsonAsync = realStatus;
  // --- the console's first screen (#444 phase 5, the `apis` slice) --------
  await ask('me, the service credential', 'GET', '/admin-api/me', 'service');
  await ask('me, read only', 'GET', '/admin-api/me', 'readOnly');
  await ask('the dashboard without admin:console', 'GET',
            '/admin-api/console/dashboard', 'service');
  await ask('announcements', 'GET', '/admin-api/announcements?since=1',
            'service');
  // --- the open API of development (authRequired off) ----------------------
  config.setOverride('adminApi.authRequired', false);
  await ask('open: me', 'GET', '/admin-api/me');
  // THE FRAME IS ONE OF THE TWO CALLS THAT NEGOTIATE THE LANGUAGE
  // (`LANGUAGE_CALLS` in admin-ui/web_runtime.ts): the console adds no
  // `Accept-Language` to it, so what arrives is the browser's own, in the
  // form a browser writes it — tags comma-joined with no space, weights on
  // all but the first. Asked in Swedish, so the frame's own prose is the
  // translated one where a namespace carries it.
  await ask('open: the console frame, catalogs as files', 'GET',
            '/admin-api/console?catalogs=files', undefined, undefined,
            { 'accept-language': 'sv-SE,sv;q=0.9,en-US;q=0.8,en;q=0.7' });
  await ask('open: the console frame', 'GET', '/admin-api/console');
  await ask('open: the dashboard', 'GET', '/admin-api/console/dashboard');
  await ask('open: console operations', 'GET',
            '/admin-api/console/operations');
  await ask('open: console document', 'GET',
            '/admin-api/console/openapi.json');
  await ask('open: the document, last (it changes the model in Node)', 'GET',
            '/admin-api/openapi.json');
  config.clearOverride('adminApi.authRequired');
  server.close();

  // --- what the Rust test's ports answer ----------------------------------
  const ports = { effective: {}, declares: {}, clientMethod: {},
                  certificate: {}, realmRefusal: {} };
  Object.keys(claimsOf).forEach(function (name) {
    const one = claimsOf[name];
    const client = String(one.claims.client_id || '');
    const carried = String(one.claims.scope || '').split(/\s+/)
      .filter(Boolean);
    const realm = realms.get(one.realm);
    const declares = realms.run(realm, function () {
      const out = {};
      SCOPES.forEach(function (s) {
        out[s] = !!scopePolicy.declares(client, s);
      });
      return out;
    });
    ports.declares[one.realm + ' ' + client] = declares;
    const kept = carried.filter(function (s) {
      return SCOPES.indexOf(s) < 0 || declares[s];
    });
    const effective = rolePermissions.effectiveRoles(one.claims, kept,
                                                     one.realm);
    ports.effective[String(one.claims.jti)] = {
      roles: effective.roles, withdrawn: effective.withdrawn,
      why: effective.why, subjectKind: effective.subject.kind,
      subjectName: String(effective.subject.name || '')
    };
    realms.run(realm, function () {
      const entry = applications.clientConfigOf(client) || {};
      ports.clientMethod[one.realm + ' ' + client] =
        String(entry.token_endpoint_auth_method || '');
      ports.certificate[one.realm + ' ' + client] =
        String(mtls.certificateDeclaration(
          applications.clientConfigOf(client)) || '');
    });
  });
  ['/admin/config', '/admin/realms', '/admin/mode'].forEach(function (page) {
    const refusal = adminScope.refusalFor(
      { authority: 'realm', identityRealm: 'acme' }, page, null, {});
    ports.realmRefusal[page] = refusal ? refusal.detail : null;
  });
  const store = persistence.status();
  const operator = process.env.CONFIG_FILE ? require(process.env.CONFIG_FILE)
                                           : null;
  const env = {};
  Object.keys(process.env).forEach(function (k) {
    if (/^(STS_|ADMIN_API_|CONFIG_FILE$)/.test(k)) {
      env[k] = process.env[k];
    }
  });
  const kids = {};
  const keySets = {};
  realms.list().forEach(function (r) {
    realms.run(r, function () {
      keySets[r.id] = JSON.parse(JSON.stringify(helpers.stsKeysFor()));
      kids[r.id] = helpers.stsKeysFor().kid;
    });
  });
  // What the console's screens read outside sts-mgmt-api (#444 phase 5).
  const consoleFacts = {
    runtime: admin.shellJson(null, null, null).runtime,
    persistence: (function () {
      const st = persistence.status();
      return { enabled: !!st.enabled, mode: String(st.mode || '') };
    })(),
    rosterAvailable: !!req('admin-ui/admin_rbac').available()
  };
  const out = {
    port: port,
    consoleFacts: consoleFacts,
    now: now,
    tables: tables,
    operator: operator,
    env: env,
    facts: { configFile: process.env.CONFIG_FILE || null,
             defaultsFile: config.DEFAULTS_FILE,
             persistsAppconfig: !!store.persistsAppconfig,
             persistsRealms: !!store.persistsRealms,
             persistenceMode: String(store.mode),
             persistenceEnabled: !!store.enabled },
    version: version.load(),
    keySets: keySets,
    kids: kids,
    tokens: tokens,
    ports: ports,
    cases: cases
  };
  log.debug("Leaving build(). " + cases.length + " case(s).");
  return out;
}

// THE CHECK RUNS IN A CHILD PROCESS OF ITS OWN (#444, phase 5), as the
// builder does: it loads `common/protocol_stack` to build the response
// models, and the in-process suite (`tests/rust_crypto_vectors.js`) has
// loaded it already where another set's check ran first — a second load
// installs every instance slot again and throws ("common/totp: an instance
// is already installed").
const CHILD_CHECK = [
  'const fs = require("fs");',
  'const mod = require(process.argv[1]);',
  'const out = [];',
  'mod.checkRustHere(process.argv[2],',
  '  JSON.parse(fs.readFileSync(process.argv[3], "utf8")),',
  '  JSON.parse(fs.readFileSync(process.argv[4], "utf8")),',
  '  function (ok, what, detail) {',
  '    out.push({ ok: !!ok, what: what, detail: detail });',
  '  });',
  'fs.writeFileSync(process.argv[5], JSON.stringify(out));'
].join('\n');

/**
 * Holds what sts-mgmt-api answered to what Node answered, in a child
 * process of its own (see `CHILD_CHECK`), and reports each check here.
 *
 * @param {string} ROOT - the repository root
 * @param {string} rustFile - the path of mgmt-api-rust.json
 * @param {string} nodeFile - the path of mgmt-api-node.json
 * @param {Function} check - `(ok, what, detail)`
 */
function checkRust(ROOT, rustFile, nodeFile, check) {
  log.debug("Entering checkRust().");
  const answerFile = rustFile + '.answer.json';
  childProcess.execFileSync(process.execPath,
    ['-e', CHILD_CHECK, __filename, ROOT, rustFile, nodeFile, answerFile],
    { env: Object.assign({}, process.env, { STS_LOG_LEVEL: 'fatal',
                                            STS_KEYS_SOURCE: 'generated' }),
      stdio: ['ignore', 'ignore', 'inherit'],
      maxBuffer: 64 * 1024 * 1024 });
  const answers = JSON.parse(fs.readFileSync(answerFile, 'utf8'));
  fs.unlinkSync(answerFile);
  answers.forEach(function (one) {
    check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving checkRust().");
}

// The settings of an answer, whatever groups they are in.
function settingsOf(answer) {
  return [].concat.apply([], (answer.groups || []).map(function (group) {
    return group.settings || [];
  }));
}

/**
 * Takes out of an answer what only the Rust runtime has to say, which its
 * own test (`mgmt_api_vectors.rs`) names one by one: the settings Node has
 * no row for, whether a setting it RETIRED can be edited and why not, the
 * counts of both, and the members of its thread pools in the API document.
 * What is left is compared with Node's answer whole.
 *
 * @param {any} mine - the answer, changed in place
 * @param {(key: string) => boolean} known - whether Node has the setting
 * @param {(key: string) => boolean} retired - whether Rust ignores it
 */
function withoutRustsOwn(mine, known, retired) {
  if (Array.isArray(mine)) {
    mine.forEach(function (one) {
      withoutRustsOwn(one, known, retired);
    });
    return;
  }
  if (!mine || typeof mine !== 'object') {
    return;
  }
  if (typeof mine.settingCount === 'number' && Array.isArray(mine.groups)) {
    const rows = settingsOf(mine);
    const own = rows.filter(function (row) {
      return row.key && !known(row.key);
    });
    mine.settingCount -= own.length;
    // A retired row is editable in Node and not here, so neither count has
    // the two kinds in it.
    mine.editableCount -= rows.filter(function (row) {
      return row.editable && (!known(row.key) || retired(row.key));
    }).length;
  }
  if (Array.isArray(mine.settings)) {
    mine.settings = mine.settings.filter(function (row) {
      return !row || !row.key || known(row.key);
    });
  }
  if (mine.key && retired(mine.key)) {
    if (mine.editable === false) {
      delete mine.restartReason;
    }
    delete mine.editable;
  }
  Object.keys(mine).forEach(function (name) {
    withoutRustsOwn(mine[name], known, retired);
  });
}

// The members of the API document that describe the Rust runtime's threads.
function withoutThreads(document) {
  const strip = function (value, names) {
    if (!value || typeof value !== 'object') {
      return;
    }
    names.forEach(function (name) {
      if (value.properties) {
        delete value.properties[name];
      }
    });
    Object.keys(value).forEach(function (name) {
      strip(value[name], names);
    });
  };
  const paths = document.paths || {};
  strip(paths['/admin-api/worker-pools'], ['runtime', 'threadPools']);
  strip(paths['/admin-api/node-health'], ['runtime', 'threads']);
  const schemas = (document.components || {}).schemas || {};
  Object.keys(schemas).forEach(function (name) {
    if (/^WithThread(Pool|Counts$)/.test(name)) {
      delete schemas[name];
    }
  });
  strip(schemas.WithPidThreadIdKind, ['allocatedBytes']);
}

// Whether two answers' bodies say the same, less what is Rust's own.
function sameAnswer(mine, theirs) {
  if (mine === theirs) {
    return true;
  }
  const both = [mine, theirs].map(function (text) {
    try {
      return JSON.parse(text);
    } catch (e) {
      log.debug("Caught in sameAnswer(): " + ((e && e.message) || e));
      return null;
    }
  });
  if (!both[0] || !both[1]) {
    return false;
  }
  const keys = {};
  const ignored = {};
  const walk = function (value, each) {
    if (value && typeof value === 'object') {
      each(value);
      Object.keys(value).forEach(function (name) {
        walk(value[name], each);
      });
    }
  };
  walk(both[1], function (value) {
    keys[value.key] = true;
  });
  walk(both[0], function (value) {
    if (/^RETIRED: /.test(String(value.restartReason))) {
      ignored[value.key] = true;
    }
  });
  both.forEach(function (answer) {
    withoutRustsOwn(answer, function (key) {
      return keys[key] === true;
    }, function (key) {
      return ignored[key] === true;
    });
    withoutThreads(answer);
  });
  return JSON.stringify(both[0]) === JSON.stringify(both[1]);
}

/**
 * Holds what sts-mgmt-api answered (`mgmt-api-rust.json`) to what Node
 * answered, and each answer to Node's own response models (#1353), the
 * check `common/response_models.ts` makes before an answer leaves. Run in
 * the child `checkRust()` starts.
 *
 * @param {string} ROOT - the repository root
 * @param {any} rust - mgmt-api-rust.json
 * @param {any} node - mgmt-api-node.json
 * @param {Function} check - `(ok, what, detail)`
 */
function checkRustHere(ROOT, rust, node, check) {
  log.debug("Entering checkRustHere().");
  const req = function (rel) {
    return require(path.join(ROOT, rel));
  };
  req('common/protocol_stack');
  const api = req('mgmt-api/admin_api');
  const spec = req('mgmt-api/admin_api_spec');
  const models = req('common/response_models');
  const checker = new models.ResponseModels({
    log: log, mark: function () {}, tag: function () {
      return '';
    } });
  const installed = checker.installed(function () {
    return spec.buildSpec(api.ROUTES, { authRequired: true });
  }, spec.refusalSchema());
  check(rust.cases.length === node.cases.length,
        'sts-mgmt-api answered every case of the /admin-api corpus',
        rust.cases.length + ' / ' + node.cases.length);
  rust.cases.forEach(function (mine, i) {
    const theirs = node.cases[i] || { answer: {} };
    check(mine.name === theirs.name && mine.status === theirs.answer.status &&
          mine.code === theirs.answer.code &&
          sameAnswer(mine.body, theirs.answer.body),
          'sts-mgmt-api answers "' + mine.name + '" as Node does',
          mine.status + ' ' + mine.code + ' / ' + theirs.answer.status +
          ' ' + theirs.answer.code);
    const url = String(theirs.url || '').split('?')[0]
      .replace(/^\/realm\/[^/]+/, '');
    const res = { statusCode: mine.status, get: function () {
      return mine.contentType || '';
    } };
    const problem = checker.problemOf(installed,
                                      { method: theirs.method, path: url },
                                      res, mine.body);
    const violation = theirs.name === 'an answer its model refuses';
    check(violation ? mine.status === 500 : !problem,
          'Node\'s response models accept sts-mgmt-api\'s answer to "' +
          mine.name + '"', problem ? problem.where : '');
  });
  log.debug("Leaving checkRustHere().");
}

module.exports = { build: build, checkRust: checkRust,
                   checkRustHere: checkRustHere };
