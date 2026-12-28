// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registered_targets.js
//
// ===========================================================================
// AN RFC 8707 RESOURCE AND A GNAP RIGHT'S LOCATIONS NAME A REGISTERED TARGET
// (#505), AND SINCE #1140 IN EVERY MODE AND FOR EVERY AUDIENCE A TOKEN CARRIES.
//
// rcbj's follow-up to #496: a `resource` at the authorization, PAR and token
// endpoints outside a token exchange, and every location of a GNAP access
// right, must name a registered target in product — one of this service's
// own resource servers, or an application registered ahead of time
// (`appRegisteredBy`), found by its oauthAudience, permission base URI,
// client_id or identifier. `common/registered_targets.ts` is the one
// definition. #1140 (rcbj, 2026-10-29): no access token for an audience no
// application object holds, in BOTH modes — development's exemption and its
// `mode.js` row are gone, and this service's own APIs are targets only while
// their #1139 objects exist.
//
//   T1. the `unregistered-resource-targets` row is no longer in
//       mode.report(): the modes no longer differ (#1140);
//   T2. the definition, in product: a registered application by each of its
//       four names is a registered target; this service's own resource
//       servers (the default resource indicator, a named authorization
//       server's, the realm's /admin-api, /account-api and /report-api)
//       are, and the deleted GNAP
//       demonstration resource server is one in neither mode (#593); an
//       address nobody registered and one only SEEN are not, in development
//       as in product (#1140);
//   T3. the authorization endpoint's request check (shared with PAR): in
//       product an unregistered resource is a REDIRECTED invalid_target
//       (STS-OAUTH-0950), a seen-only one too; a registered application's
//       audience and the default resource indicator pass; development
//       refuses the same (#1140);
//   T4. the token endpoint: in product an unregistered resource is a 400
//       invalid_target (STS-OAUTH-0951) before the grant is looked at; a
//       registered one and one of this service's own pass the check; a
//       token exchange is not asked (its targets are RFC 8693's);
//       development refuses the same (#1140);
//   T5. GNAP's request stage: in product a right whose location names no
//       registered resource server, or a seen-only one, is refused
//       invalid_request (STS-GNAP-0903); a location at or under a
//       registered GNAP resource server's gnapResourceServerUri, a
//       registered application's audience pass; a reference string is not
//       asked; development refuses the same (#1140);
//   T6. GNAP's request stage, in BOTH modes (#593, rcbj's decision 4 on
//       #591): an access token request whose access names no resource
//       server — a location naming none, an unknown reference, an
//       uncatalogued type with no location — is refused invalid_request
//       (STS-GNAP-0904), the second of two tokens by its index; one naming
//       a registered GNAP resource server, or this service's Shared Signals
//       transmitter by its scope or the `ssf` type, is not; there is no
//       default audience any more.
//   T7. THE PLAN (#1140): `accessTokenPlan()` refuses invalid_target
//       (STS-OAUTH-0986) a token whose audience no application object holds
//       — an unknown resource, in development too — and plans the default
//       audience, a client's own client_id and an own API; once
//       `sts-report-api` and `sts-resource` are absent, the way a restored
//       directory that never held them is, /report-api and the default
//       audience are refused. An operator cannot delete them (#1393).
//       T7d. AN APPLICATION MAPPED TO AN AUTHORIZATION SERVER (#3028) is
//       planned only there (`STS-AGENT-0905`), including by its own client
//       id. Empty and a stored `default` are the realm's default server.
//       A stored id still names that profile after the profile is removed.
//       A sighting is not constrained. A base with no server segment stays
//       the default server even when a profile id equals the realm id.
//
// IN PROCESS, in a throwaway realm, because the cases are product's and
// development's both and a job over HTTP runs in one mode.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const HttpStatus = require('../common/http_status');
require('../common/app');
const applications = require('../common/applications');
require('../ldap/ldap_server');
const mode = require('../common/mode');
const errorCodes = require('../common/error_codes');
const RegisteredTargets = require('../common/registered_targets');

const log = require('bunyan').createLogger({
  name: 'registered_targets',
  level: process.env.LOG_LEVEL || 'info' });

const HOST = 'sts.rt.example';
const API = 'https://api.rt-registered.example';
const BASE_URI = 'https://perm.rt-registered.example/';
const GNAP_RS = 'https://rs.rt-registered.example/api';
const NOBODY = 'https://nobody.rt.example/api';
const REDIRECT = 'https://rt-client.example/cb';

function inMode(m, fn) {
  log.debug("Entering inMode(). " + m);
  config.setOverride('global.mode', m);
  try {
    log.debug("Leaving inMode().");
    return fn();
  } finally {
    config.clearOverride('global.mode');
  }
}

async function inModeAsync(m, fn) {
  log.debug("Entering inModeAsync(). " + m);
  config.setOverride('global.mode', m);
  try {
    log.debug("Leaving inModeAsync().");
    return await fn();
  } finally {
    config.clearOverride('global.mode');
  }
}

// A request on this realm's address: a query for the authorization
// endpoint, a form body for the token endpoint.
function request(query, form) {
  log.debug("Entering request().");
  const headers = { host: HOST,
                    'content-type': 'application/x-www-form-urlencoded' };
  log.debug("Leaving request().");
  return { method: form ? 'POST' : 'GET', path: '/oauth2/token',
           url: '/oauth2/token', originalUrl: '/oauth2/token',
           query: query || {}, headers: headers, cookies: {},
           body: form ? new URLSearchParams(form).toString() : '',
           protocol: 'https', secure: true, ip: '127.0.0.1',
           socket: { remoteAddress: '127.0.0.1' },
           get: function (k) {
             return headers[String(k).toLowerCase()];
           } };
}

function fakeRes() {
  log.debug("Entering fakeRes().");
  const res = { statusCode: HttpStatus.OK, headers: {}, body: '', locals: {} };
  res.status = function (n) {
    res.statusCode = n;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.set = function (k, v) {
    res.headers[String(k).toLowerCase()] = v;
    return res;
  };
  res.setHeader = res.set;
  res.getHeader = function (k) {
    return res.headers[String(k).toLowerCase()];
  };
  res.cookie = function () {
    return res;
  };
  res.redirect = function (n, where) {
    res.statusCode = typeof n === 'number' ? n : HttpStatus.FOUND;
    res.headers.location = String(typeof n === 'number' ? where : n);
    return res;
  };
  res.send = function (b) {
    res.body = String(b);
    return res;
  };
  res.end = res.send;
  res.json = function (b) {
    res.body = JSON.stringify(b);
    return res;
  };
  log.debug("Leaving fakeRes().");
  return res;
}

function modeRow(t) {
  log.debug("Entering modeRow().");
  const row = mode.report().requirements.filter(function (one) {
    return one.id === 'unregistered-resource-targets';
  })[0];
  t.check(!row,
          'T1. the unregistered-resource-targets row is gone: the modes no ' +
          'longer differ (#1140)', JSON.stringify(row));
  log.debug("Leaving modeRow().");
}

function fixtures(t) {
  log.debug("Entering fixtures().");
  const made = [
    applications.createApplication({ identifier: 'rt-api',
      protocols: ['oauth2'],
      fields: { oauthAudience: [API], oauthClientId: 'rt-api-client' } }),
    applications.createApplication({ identifier: 'rt-perm',
      protocols: ['oauth2'],
      fields: { oauthPermissionBaseUri: BASE_URI,
                oauthPermission: ['read|Read it'] } }),
    applications.createApplication({ identifier: 'rt-oauth',
      protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: 'rt-oauth',
                oauthRedirectUri: [REDIRECT],
                oauthTokenEndpointAuthMethod: 'none',
                // T4c's exchange is declared too, or it would be refused
                // for its grant type before the target check is reached
                // and pass for the wrong reason (#289).
                oauthGrantType: ['authorization_code',
                  'urn:ietf:params:oauth:grant-type:token-exchange'] } }),
    applications.createApplication({ identifier: 'rt-gnap-rs',
      kind: 'gnap-resource-server', protocols: ['gnap'],
      fields: { gnapResourceServerUri: GNAP_RS } })
  ];
  t.check(made.every(function (one) {
    return one && one.ok;
  }), 'precondition: the applications were registered',
          JSON.stringify(made));
  // A SEEN-ONLY target: a development sighting with an audience and a GNAP
  // resource server address, and no appRegisteredBy.
  const seen = 'https://seen-' + process.pid + '.rt.example/api';
  inMode('development', function () {
    return applications.seen({ identifier: 'rt-seen-' + process.pid,
                               kind: 'gnap-resource-server',
                               protocol: 'GNAP',
                               fields: { oauthAudience: seen,
                                         gnapResourceServerUri: seen },
                               note: 'filed by ' + __filename });
  });
  const filed = applications.get('rt-seen-' + process.pid);
  t.check(!!filed && !filed.registeredBy,
          'precondition: development filed a seen-only target');
  log.debug("Leaving fixtures().");
  return { seen: seen };
}

function definition(t, f) {
  log.debug("Entering definition().");
  const req = request({});
  const base = require('../common/helpers').baseUrlOf(req);
  const registered = [API, 'rt-api-client', 'rt-api', BASE_URI,
                      BASE_URI.slice(0, -1)];
  const own = [base + '/resource', base + '/as1/resource',
               base + '/admin-api', base + '/account-api',
               base + '/report-api'];
  // THE GNAP DEMONSTRATION RESOURCE SERVER was deleted by #593, and with it
  // its place among the registered targets, in development too.
  const demoRs = base + '/gnap/rs/resource';
  const demoInDevelopment = inMode('development', function () {
    return RegisteredTargets.ownResourceServer(demoRs, req);
  });
  const product = inMode('product', function () {
    return { registered: RegisteredTargets.unregistered(registered, req),
             own: RegisteredTargets.unregistered(own, req),
             owners: own.map(function (one) {
               return RegisteredTargets.ownResourceServer(one, req);
             }),
             strangers: RegisteredTargets.unregistered(
               [NOBODY, f.seen, base + '/other', base + '/resource/x'], req),
             demoRs: RegisteredTargets.unregistered([demoRs], req)
           };
  });
  t.check(product.registered.length === 0,
          'T2. product: a registered application is a registered target by ' +
          'its audience, client_id, identifier and permission base URI ' +
          '(normalised)', JSON.stringify(product.registered));
  t.check(product.own.length === 0 && product.owners.every(Boolean),
          'T2b. product: this service\'s own resource servers — the default ' +
          'resource indicator, a named authorization server\'s, the realm\'s ' +
          '/admin-api, /account-api and /report-api — are registered targets',
          JSON.stringify(product));
  t.check(product.demoRs.length === 1 && !demoInDevelopment,
          'T2d. /gnap/rs/resource is a registered target in neither mode: ' +
          'the demonstration resource server was deleted (#593)',
          JSON.stringify([product.demoRs, demoInDevelopment]));
  t.check(product.strangers.length === 4,
          'T2c. product: an address nobody registered, one only seen, and ' +
          'paths of this service that are no resource server are not',
          JSON.stringify(product.strangers));
  const dev = inMode('development', function () {
    return RegisteredTargets.unregistered([NOBODY, f.seen], req);
  });
  t.check(dev.length === 2,
          'T2e. development: an address nobody registered and one only seen ' +
          'are not registered targets either (#1140)', JSON.stringify(dev));
  log.debug("Leaving definition().");
  return base;
}

function authorize(t, f, base) {
  log.debug("Entering authorize().");
  const oauth2 = require('../oauth-oidc/oauth2');
  const server = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
  const vet = function (m, resource) {
    log.debug("Entering vet(). " + m);
    const query = { response_type: 'code', scope: 'openid',
                    client_id: 'rt-oauth', redirect_uri: REDIRECT,
                    state: 's', nonce: 'n',
                    code_challenge: 'x'.repeat(43),
                    code_challenge_method: 'S256' };
    if (resource !== undefined) {
      query.resource = resource;
    }
    const out = inMode(m, function () {
      return server.vetAuthorizationRequest(request(query));
    });
    log.debug("Leaving vet().");
    return { ok: !!out.ok, code: out.code || '', error: out.error || '',
             redirect: !!out.redirect, description: out.description || '',
             verified: !!out.verifiedRedirect };
  };
  const refused = [vet('product', NOBODY), vet('product', f.seen),
                   vet('product', [API, NOBODY]),
                   vet('development', NOBODY), vet('development', f.seen)];
  t.check(refused.every(function (r) {
    return !r.ok && r.code === 'STS-OAUTH-0950' &&
      r.error === 'invalid_target' && r.redirect === true;
  }), 'T3. product: an authorization request whose resource names no ' +
          'registered target (unknown, seen-only, or one of two) is a ' +
          'redirected invalid_target (STS-OAUTH-0950), in development too',
          JSON.stringify(refused));
  const passed = [vet('product', API), vet('product', base + '/resource'),
                  vet('product', base + '/account-api'),
                  vet('product', base + '/report-api'),
                  vet('product', undefined), vet('development', API)];
  t.check(passed.every(function (r) {
    return r.code !== 'STS-OAUTH-0950';
  }), 'T3b. a registered application\'s audience, the default resource ' +
          'indicator, /account-api and /report-api pass, as does no ' +
          'resource',
          JSON.stringify(passed));
  // #26: the refusal says the address is the registered client's own, and
  // RFC 9700 mode's authenticate-before-redirect rule lets exactly that one
  // go back with nobody signed in; without it the page stays.
  t.check(refused.every(function (r) {
    return r.verified === true;
  }), 'T3d. the refusal marks rt-oauth\'s registered redirect URI as ' +
          'verified (#26)', JSON.stringify(refused));
  const bcp = require('../oauth-oidc/oauth2_bcp');
  const policies = inMode('product', function () {
    return [bcp.redirectPolicyFor({ hasSession: false,
                                    verifiedRedirect: true }),
            bcp.redirectPolicyFor({ hasSession: false })];
  });
  t.check(policies[0].redirect === true && policies[1].redirect === false &&
          policies[1].requirement === 'authenticate-before-redirect',
          'T3e. product, nobody signed in: a verified invalid_target is ' +
          'redirected, any other error is still shown (#26)',
          JSON.stringify(policies));
  log.debug("Leaving authorize().");
  return server;
}

async function token(t, f, base, server) {
  log.debug("Entering token().");
  const ask = async function (m, form) {
    log.debug("Entering ask(). " + m);
    const res = fakeRes();
    await inModeAsync(m, function () {
      return server.tokenGrant(request({}, form), res);
    });
    log.debug("Leaving ask().");
    return { status: res.statusCode, code: errorCodes.codeOf(res) || '',
             body: res.body.slice(0, 300) };
  };
  const code = function (resource) {
    log.debug("Entering code().");
    log.debug("Leaving code().");
    return { grant_type: 'authorization_code', client_id: 'rt-oauth',
             code: 'not-a-code-' + process.pid, redirect_uri: REDIRECT,
             code_verifier: 'v'.repeat(43), resource: resource };
  };
  const refused = [await ask('product', code(NOBODY)),
                   await ask('product', code(f.seen)),
                   await ask('development', code(NOBODY))];
  t.check(refused.every(function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.code === 'STS-OAUTH-0951' &&
      /invalid_target/.test(r.body);
  }), 'T4. product: a token request whose resource names no registered ' +
          'target is a 400 invalid_target (STS-OAUTH-0951)',
          JSON.stringify(refused));
  const passed = [await ask('product', code(API)),
                  await ask('product', code(base + '/admin-api')),
                  await ask('product', code(base + '/account-api')),
                  await ask('product', code(base + '/report-api')),
                  await ask('development', code(API))];
  t.check(passed.every(function (r) {
    return r.code !== 'STS-OAUTH-0951';
  }), 'T4b. a registered application and one of this service\'s own pass ' +
          'the check, in either mode',
          JSON.stringify(passed));
  const exchange = await ask('product', {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    client_id: 'rt-oauth', subject_token: 'x.y.z',
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    resource: NOBODY });
  t.check(exchange.code !== 'STS-OAUTH-0951',
          'T4c. a token exchange is not asked: its targets are RFC 8693\'s',
          JSON.stringify(exchange));
  log.debug("Leaving token().");
}

async function gnap(t, f, _base) {
  log.debug("Entering gnap().");
  const grantsModule = require('../gnap/gnap_grants');
  const grants = new grantsModule.GnapGrants(
    grantsModule.GnapGrants.defaultDeps());
  const app = { identifier: 'rt-gnap-client', fields: {} };
  const judge = async function (m, access) {
    log.debug("Entering judge(). " + m);
    const out = await inModeAsync(m, function () {
      return grants.judgeRequested(request({}), { as: 'default' }, app,
                                   [{ label: '', access: access }],
                                   'pending');
    });
    log.debug("Leaving judge().");
    return { ok: !!out.ok, code: errorCodes.codeOf(out) || out.errorCode ||
             '', error: out.gnapError || '', status: out.status || 0 };
  };
  const right = function (locations) {
    log.debug("Entering right().");
    log.debug("Leaving right().");
    return { type: 'https://rt.example/photos', actions: ['read'],
             locations: locations };
  };
  const refused = [await judge('product', [right([NOBODY])]),
                   await judge('product', [right([f.seen])]),
                   await judge('product', [right([GNAP_RS, NOBODY])]),
                   await judge('development', [right([NOBODY])]),
                   await judge('development', [right([f.seen])])];
  t.check(refused.every(function (r) {
    return !r.ok && r.code === 'STS-GNAP-0903' &&
      r.error === 'invalid_request' && r.status === HttpStatus.BAD_REQUEST;
  }), 'T5. product: a right whose location names no registered resource ' +
          'server (unknown, seen-only, or one of two) is refused ' +
          'invalid_request (STS-GNAP-0903)', JSON.stringify(refused));
  const passed = [await judge('product', [right([GNAP_RS])]),
                  await judge('product', [right([GNAP_RS + '/photos/1'])]),
                  await judge('product', [right([API])]),
                  await judge('product', ['rt-some-reference']),
                  await judge('development', [right([GNAP_RS])])];
  t.check(passed.every(function (r) {
    return r.code !== 'STS-GNAP-0903';
  }), 'T5b. a location at or under a registered GNAP resource server, a ' +
          'registered application\'s audience pass in product, a ' +
          'reference is not asked, in either mode',
          JSON.stringify(passed));
  log.debug("Leaving gnap().");
}

// T6 (#593): a token for nobody in particular, in both modes.
async function nobody(t) {
  log.debug("Entering nobody().");
  const grantsModule = require('../gnap/gnap_grants');
  const grants = new grantsModule.GnapGrants(
    grantsModule.GnapGrants.defaultDeps());
  const app = { identifier: 'rt-gnap-client', fields: {} };
  const judge = async function (m, tokens) {
    log.debug("Entering judge(). " + m);
    const out = await inModeAsync(m, function () {
      return grants.judgeRequested(request({}), { as: 'default' }, app,
                                   tokens, 'pending');
    });
    log.debug("Leaving judge().");
    return { ok: !!out.ok, code: errorCodes.codeOf(out) || out.errorCode ||
             '', error: out.gnapError || '', status: out.status || 0,
             why: String(out.why || '').slice(0, 160) };
  };
  const one = function (access) {
    log.debug("Entering one().");
    log.debug("Leaving one().");
    return [{ label: '', access: access }];
  };
  const photos = function (locations) {
    log.debug("Entering photos().");
    log.debug("Leaving photos().");
    const right = { type: 'https://rt.example/photos', actions: ['read'] };
    if (locations) {
      right.locations = locations;
    }
    return right;
  };
  const refused = [];
  for (const m of ['development', 'product']) {
    refused.push(await judge(m, one(['rt-unknown-reference'])));
  }
  refused.push(await judge('development', one([photos(null)])));
  t.check(refused.every(function (r) {
    return !r.ok && r.code === 'STS-GNAP-0904' &&
      r.error === 'invalid_request' && r.status === HttpStatus.BAD_REQUEST;
  }), 'T6. an access token request naming no resource server — an unknown ' +
          'reference in either mode, an uncatalogued ' +
          'type with no location — is refused invalid_request ' +
          '(STS-GNAP-0904)', JSON.stringify(refused));
  const second = await judge('development', [
    { label: 'a', access: [photos([GNAP_RS])] },
    { label: 'b', access: ['rt-unknown-reference'] }]);
  t.check(second.code === 'STS-GNAP-0904' &&
          /access_token\[1\]/.test(second.why),
          'T6b. of two tokens, the one naming nobody is refused by its index',
          JSON.stringify(second));
  const passed = [];
  for (const m of ['development', 'product']) {
    passed.push(await judge(m, one([photos([GNAP_RS])])));
    passed.push(await judge(m, one(['ssf.read'])));
    passed.push(await judge(m, one(['ssf.manage'])));
    passed.push(await judge(m, one([{ type: 'ssf', actions: ['read'] }])));
  }
  passed.push(await judge('development', []));
  t.check(passed.every(function (r) {
    return r.code !== 'STS-GNAP-0904';
  }), 'T6c. a token naming a registered GNAP resource server, or this ' +
          'service\'s Shared Signals transmitter by its scope or the ssf ' +
          'type, is not refused for it in either mode; nor is a request for ' +
          'no access token', JSON.stringify(passed));
  log.debug("Leaving nobody().");
}

// T7 (#1140): the plan every minted access token goes through.
function plan(t, f, base, server) {
  log.debug("Entering plan().");
  const req = request({});
  const ask = function (m, explicit, clientId) {
    log.debug("Entering ask(). " + m);
    const out = inMode(m, function () {
      return server.accessTokenPlan(base, '', clientId || 'rt-oauth',
                                    explicit, null, req);
    });
    log.debug("Leaving ask().");
    return { audiences: out.audiences || [],
             code: out.refusal ? errorCodes.codeOf(out.refusal) || '' : '',
             error: out.refusal ? out.refusal.error : '' };
  };
  const refused = [ask('development', [NOBODY]), ask('product', [NOBODY]),
                   ask('development', [f.seen])];
  t.check(refused.every(function (r) {
    return r.code === 'STS-OAUTH-0986' && r.error === 'invalid_target';
  }), 'T7. a token whose audience no application object holds is not ' +
          'planned, in either mode (STS-OAUTH-0986)', JSON.stringify(refused));
  const planned = [ask('development', []), ask('product', []),
                   ask('development', ['rt-api-client'], 'rt-api-client'),
                   ask('development', [API]),
                   ask('development', [base + '/report-api'])];
  t.check(planned.every(function (r) {
    return !r.code && r.audiences.length === 1;
  }), 'T7b. the default audience, a client\'s own client_id, a registered ' +
          'application\'s audience and an own API are planned',
          JSON.stringify(planned));
  mappingPlan(t, f, base, server);
  // An operator's delete is refused (#1393). The absence this plan is
  // specified to refuse is a restored directory that never held the entry,
  // and absentForReseed is that stand-in. It is not an operator door.
  const gone = ['sts-report-api', 'sts-resource'].map(function (id) {
    return applications.absentForReseed(id);
  });
  t.check(gone.every(function (one) {
    return one === true;
  }), 'precondition: the reports API\'s and the default resource\'s ' +
          'entries are absent, as a restored directory that never held ' +
          'them would', JSON.stringify(gone));
  const after = [ask('development', [base + '/report-api']),
                 ask('development', [])];
  t.check(after.every(function (r) {
    return r.code === 'STS-OAUTH-0986';
  }), 'T7c. with its object deleted, /report-api is refused, and so is the ' +
          'default audience', JSON.stringify(after));
  log.debug("Leaving plan().");
}

// T7d (#3028): the authorization server an application is mapped to.
function mappingPlan(t, f, base, server) {
  log.debug("Entering mappingPlan().");
  const servers = require('../oauth-oidc/authorization_servers');
  const RAS = 'payroll-as';
  const OTHER = 'other-as';
  const MAPPED = 'https://mapped.rt-registered.example/api';
  const EXPLICIT = 'https://explicit-default.rt-registered.example/api';
  const PERM = 'https://perm-mapped.rt-registered.example/';
  const REALM_AUD = 'https://realm-id.rt-registered.example/api';
  const IDENTIFIER = 'rt-payroll-app';
  const asReq = function (id) {
    log.debug("Entering asReq().");
    const copy = request({});
    if (id) {
      copy.__asProfile = id;
    }
    log.debug("Leaving asReq().");
    return copy;
  };
  const askAt = function (m, explicit, clientId, on, at) {
    log.debug("Entering askAt(). " + m);
    const out = inMode(m, function () {
      return server.accessTokenPlan(at || base, '', clientId || 'rt-oauth',
        explicit, null, on);
    });
    log.debug("Leaving askAt().");
    return {
      code: out.refusal ? errorCodes.codeOf(out.refusal) || '' : '',
      error: out.refusal ? out.refusal.error : '',
      description: out.refusal
        ? String(out.refusal.description || '') : '',
      audiences: out.audiences || []
    };
  };
  const madeServers = [RAS, OTHER].map(function (id) {
    const created = servers.create({ id: id, label: id });
    const set = created.ok ? servers.setMember(id,
      'resource_authorization', { issuers: [] }) : created;
    return !!(created.ok && set.ok);
  });
  t.check(madeServers.every(Boolean),
    'precondition: two Resource Authorization Servers',
    JSON.stringify(madeServers));
  const apps = [
    applications.createApplication({ identifier: IDENTIFIER,
      protocols: ['oauth2'],
      fields: { oauthAudience: [MAPPED],
        oauthClientId: 'rt-mapped-client',
        oauthResourceAuthorizationServer: RAS } }),
    applications.createApplication({ identifier: 'rt-explicit-default',
      protocols: ['oauth2'],
      fields: { oauthAudience: [EXPLICIT],
        oauthResourceAuthorizationServer: 'default' } }),
    applications.createApplication({ identifier: 'rt-mapped-perm',
      protocols: ['oauth2'],
      fields: { oauthPermissionBaseUri: PERM,
        oauthPermission: ['read|Read it'],
        oauthResourceAuthorizationServer: RAS } })
  ];
  t.check(apps.every(function (one) {
    return one && one.ok;
  }), 'precondition: the mapped applications were registered',
      JSON.stringify(apps));
  const row = applications.resourceServerMismatch(MAPPED, 'default');
  t.check(!!row && Object.keys(row).sort().join(',') ===
      'here,mapped,target' && row.target === MAPPED &&
      row.mapped === RAS && row.here === 'default',
    'T7d. the mismatch names the audience and the two profiles',
    JSON.stringify(row));
  const refused = ['development', 'product'].map(function (m) {
    return askAt(m, [MAPPED], 'rt-oauth', asReq(''), base);
  });
  const own = ['development', 'product'].map(function (m) {
    return askAt(m, ['rt-mapped-client'], 'rt-mapped-client', asReq(''),
      base);
  });
  t.check(refused.concat(own).every(function (r) {
    return r.code === 'STS-AGENT-0905' && r.error === 'invalid_target' &&
      r.description.indexOf(RAS) >= 0 &&
      r.description.indexOf(IDENTIFIER) < 0;
  }), 'T7d. a mapped audience, and the client\'s own client id, are ' +
      'refused at the default server in either mode (STS-AGENT-0905)',
      JSON.stringify(refused.concat(own)));
  const allowed = ['development', 'product'].map(function (m) {
    return askAt(m, [MAPPED], 'rt-oauth', asReq(RAS), base);
  });
  t.check(allowed.every(function (r) {
    return !r.code && r.audiences.length === 1;
  }), 'T7d. the same audience is planned when the request is that server',
      JSON.stringify(allowed));
  const elsewhere = askAt('development', [API], 'rt-api-client', asReq(RAS),
    base);
  t.check(elsewhere.code === 'STS-AGENT-0905' &&
      elsewhere.error === 'invalid_target',
    'T7d. an application with no mapping is refused at a named server',
    JSON.stringify(elsewhere));
  const atDefault = askAt('development', [EXPLICIT], 'rt-oauth', asReq(''),
    base);
  const atNamed = askAt('development', [EXPLICIT], 'rt-oauth', asReq(RAS),
    base);
  t.check(!atDefault.code && atNamed.code === 'STS-AGENT-0905',
    'T7d. a stored default is the realm\'s default server',
    JSON.stringify([atDefault, atNamed]));
  const permDefault = askAt('development', [PERM], 'rt-oauth', asReq(''),
    base);
  const permNamed = askAt('development', [PERM], 'rt-oauth', asReq(RAS),
    base);
  t.check(permDefault.code === 'STS-AGENT-0905' && !permNamed.code,
    'T7d. a permission base is the same mapping',
    JSON.stringify([permDefault, permNamed]));
  const namedBase = askAt('development', [MAPPED], 'rt-oauth', null,
    base + '/' + RAS);
  t.check(!namedBase.code && namedBase.audiences.length === 1,
    'T7d. a base under a stored profile, with no request, is that server',
    JSON.stringify(namedBase));
  const seen = applications.resourceServerMismatch(f.seen, 'default');
  const seenNamed = applications.resourceServerMismatch(f.seen, RAS);
  t.check(seen === null && seenNamed === null,
    'T7d. a sighting is not constrained',
    JSON.stringify([seen, seenNamed]));
  const removed = servers.remove(RAS);
  t.check(removed.ok === true,
    'precondition: the mapped profile was removed',
    JSON.stringify(removed));
  const still = askAt('development', [MAPPED], 'rt-oauth', asReq(RAS), base);
  const atHome = askAt('development', [MAPPED], 'rt-oauth', asReq(''), base);
  const other = askAt('development', [MAPPED], 'rt-oauth', asReq(OTHER),
    base);
  const derivedGone = askAt('development', [MAPPED], 'rt-oauth', null,
    base + '/' + RAS);
  t.check(!still.code && atHome.code === 'STS-AGENT-0905' &&
      other.code === 'STS-AGENT-0905' &&
      derivedGone.code === 'STS-AGENT-0905',
    'T7d. the stored id still names that profile after it is removed, ' +
      'and a base that only looks like it is the default server',
    JSON.stringify([still, atHome, other, derivedGone]));
  const realmId = String(realms.current().id);
  const same = servers.create({ id: realmId, label: 'The realm id' });
  const sameSet = same.ok ? servers.setMember(realmId,
    'resource_authorization', { issuers: [] }) : same;
  const realmApp = applications.createApplication({
    identifier: 'rt-realm-id', protocols: ['oauth2'],
    fields: { oauthAudience: [REALM_AUD],
      oauthResourceAuthorizationServer: realmId } });
  t.check(!!(same.ok && sameSet.ok && realmApp.ok),
    'precondition: a profile whose id is the realm id',
    JSON.stringify([same, sameSet, realmApp]));
  const realmBase = askAt('development', [REALM_AUD], 'rt-oauth', null,
    base);
  t.check(realmBase.code === 'STS-AGENT-0905' &&
      realmBase.description.indexOf(realmId) >= 0,
    'T7d. a base with no server segment stays the default server even ' +
      'when a profile id is the realm id',
    JSON.stringify(realmBase));
  log.debug("Leaving mappingPlan().");
}

function run(t) {
  log.debug("Entering run().");
  modeRow(t);
  const id = 'rt-' + process.pid;
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving run().");
    return undefined;
  }
  let done;
  try {
    done = realms.run(made.realm, function () {
      const f = fixtures(t);
      const base = definition(t, f);
      const server = authorize(t, f, base);
      return token(t, f, base, server).then(function () {
        return gnap(t, f, base);
      }).then(function () {
        return nobody(t);
      }).then(function () {
        return plan(t, f, base, server);
      });
    });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    realms.remove(id);
    throw e;
  }
  log.debug("Leaving run().");
  return Promise.resolve(done).then(function () {
    realms.remove(id);
  }, function (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    realms.remove(id);
    throw e;
  });
}

module.exports = {
  name: 'registered_targets',
  describe: 'in product an RFC 8707 resource and a GNAP right\'s locations ' +
            'name a registered target — one of this service\'s own resource ' +
            'servers or a registered application — or are refused; ' +
            'development is unchanged (#505); and a GNAP token naming no ' +
            'resource server is refused in both modes (#593)',
  run: run
};
