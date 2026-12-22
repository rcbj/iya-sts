// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/ssf-auth-vectors.js
//
// ---------------------------------------------------------------------------
// WHO MAY READ AND CHANGE A STREAM, AS NODE DECIDES IT (#444, phase 9, the
// `ssf` slice): `ssf/ssf_auth.ts`'s `authenticate()`, for `ssf-vectors.js`.
//
// Whether a credential is genuine is given to each case (`facts`), which is
// what the Rust half takes through its `Credentials` trait; everything after
// that is the service's own. The GNAP access matcher is the real one, and
// its answers are written out. A builder is a tool and logs nothing.
// ---------------------------------------------------------------------------

const NEEDS = ['none', 'read', 'write'];
const BASE = 'https://idp.vectors.example:8443';

const SETTINGS = [
  {},
  { 'ssf.authBasic': false, 'ssf.authClientCert': false,
    'gnap.enabled': false },
  { 'ssf.authScopeRead': 'signals:read',
    'ssf.authScopeWrite': 'signals:write' },
  { 'ssf.authScopeRead': 'signals', 'ssf.authScopeWrite': 'signals' },
  { 'ssf.authScopeWrite': 'ssf.read' },
  { 'ssf.authBasic': false }
];

const MODES = [
  { gates: true, verifies: true, restricts: true },
  { gates: true, verifies: false, restricts: false },
  { gates: false, verifies: false, restricts: false },
  { gates: true, verifies: true, restricts: false }
];

const DECLARED = {
  'rp-manage': ['openid', 'ssf.manage'],
  'rp-read': ['ssf.read'],
  'rp-own': ['signals:write', 'signals'],
  'rp-both': ['ssf.read', 'ssf.manage', 'signals:read'],
  'rp-none': ['openid'],
  'rp-empty': []
};

const SCOPES = ['ssf.read', 'ssf.manage', 'openid ssf.read ssf.manage',
  'signals:read', 'signals:write', 'signals', ' ssf.manage\tx ', '', 'SSF.READ',
  'openid'];

const ACCESS = [
  ['ssf.read'], ['ssf.manage'], ['ssf.read', 'ssf.manage'], ['openid'], [],
  ['signals:read'], ['signals'],
  [{ type: 'ssf', actions: ['read'] }],
  [{ type: 'ssf', actions: ['write'] }],
  [{ type: 'ssf' }],
  [{ type: 'other', actions: ['read', 'write'] }],
  [{ type: 'ssf', actions: ['read'] }, 'ssf.manage']
];

const WANTED = ['ssf.read', 'ssf.manage', 'signals:read', 'signals:write',
  'signals', { type: 'ssf', actions: ['read'] },
  { type: 'ssf', actions: ['write'] }];

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

function basic(text) {
  return 'Basic ' + Buffer.from(text, 'utf8').toString('base64');
}

function tokenCases() {
  const out = [];
  const add = function (token, header) {
    out.push({ authorization: header || 'Bearer x', token: token });
  };
  add({ refused: { status: 401, description: 'no proof',
                   headers: { 'WWW-Authenticate': 'DPoP error="x"' },
                   code: 'STS-SSF-0003' } }, 'DPoP x');
  add({ refused: {} });
  add({ claims: { typ: 'Bearer', scope: 'ssf.manage' }, verified: false });
  ['Refresh', '', undefined, 'bearer', 'ID', ['Bearer'], 7]
    .forEach(function (typ) {
      add({ claims: { typ: typ, scope: 'ssf.manage', client_id: 'rp-manage',
                      sub: 'rp-manage' }, verified: true });
    });
  Object.keys(DECLARED).concat(['nobody', ''])
    .forEach(function (client, i) {
      SCOPES.forEach(function (scope, j) {
        const sub = ['urn:uuid:0a', client, 'urn:sts:client:' + client, '',
          'urn:sts:client:other'][(i + j) % 5];
        add({ claims: { typ: 'Bearer', scope: scope, client_id: client,
                        sub: sub },
              verified: true, dpop: (i + j) % 3 === 0 },
            (i + j) % 3 === 0 ? 'DPoP x' : 'bEARER x');
      });
    });
  add({ claims: { typ: 'Bearer', client_id: 'rp-manage', sub: 'x' },
        verified: true });
  add({ claims: { typ: 'Bearer', scope: ['ssf.manage'],
                  client_id: 'rp-manage', sub: 'x' }, verified: true });
  return out;
}

function gnapCases() {
  const out = [];
  const add = function (gnap) {
    out.push({ authorization: 'GNAP x', gnap: gnap });
  };
  const good = { ok: true, method: 'httpsig',
                 record: { instanceId: 'rp-manage', format: 'opaque',
                           access: ['ssf.manage'], rsIdentifiers: [] } };
  add({ unjudged: true });
  add({ shared: true });
  add({ presented: null });
  add({ presented: good, spent: null });
  add({ presented: good, spent: { ok: false, why: 'seen before' } });
  add({ presented: good,
        spent: { ok: false, why: 'replayed', code: 'STS-SSF-0104' } });
  add({ presented: { ok: false, why: 'expired' } });
  add({ presented: { ok: false, why: 'bad key', gnapError: 'invalid_client',
                     code: 'STS-SSF-0105' } });
  add({ presented: Object.assign({}, good, { record: Object.assign({},
    good.record, { rsIdentifiers: ['rs-1', 'rs-2'] }) }) });
  ACCESS.forEach(function (access) {
    ['rp-manage', 'rp-read', 'rp-own', 'rp-both', 'rp-none', 'nobody', '']
      .forEach(function (client) {
        add({ presented: { ok: true, method: 'mtls', record: {
          instanceId: client, format: 'jwt', access: access } } });
      });
  });
  return out;
}

function basicCases() {
  const out = [];
  const add = function (header, answer, more) {
    out.push(Object.assign({ authorization: header, password: answer },
                           more || {}));
  };
  [['alice:pw', 'ok'], ['alice:', 'ok'], ['alice', 'ok'], ['al:p:w', 'ok'],
    ['\u00fcser:p\u00e4ss\u00ff>?', 'ok'], ['alice:pw', 'app-password'],
    ['alice:invalid', 'reserved-refusal'], ['bob:x', 'no-password'],
    ['bob:x', 'second-factor-required'], [':pw', 'ok'], ['', 'ok']]
    .forEach(function (one) {
      [true, false].forEach(function (admin) {
        add(basic(one[0]), one[1], { admin: admin });
      });
    });
  add(basic('alice:pw'), 'ok', { blocked: true, admin: true });
  add('basic ', 'ok', { admin: true });
  add('BASIC  ' + basic('alice:pw').slice(6) + ' ', 'ok', { admin: true });
  add('Basic !!!!', 'ok', { admin: true });
  return out;
}

function certificateCases() {
  const out = [];
  const add = function (certificate, more) {
    out.push(Object.assign({ authorization: '', certificate: certificate },
                           more || {}));
  };
  const holder = function (kind, name, over) {
    return { ok: true, identity: Object.assign({ issuedHere: true,
      accepted: true, kind: kind, username: name, serialHex: '0a0b',
      why: 'issued to ' + name }, over || {}) };
  };
  out.push({ authorization: '' });
  out.push({ authorization: 'Negotiate abc' });
  out.push({ authorization: 'Negotiate abc',
             certificate: holder('application', 'rp-manage') });
  add(null);
  add(holder('application', 'rp-manage'),
      { revocation: { refused: true, why: 'on the CRL' } });
  add(holder('application', 'rp-manage'),
      { revocation: { refused: true, why: '',
                      code: 'STS-PKI-0117' } });
  add({ ok: false, error: 'NOT_STORED', why: 'x' });
  add({ ok: false, error: 'STORED_TWICE', why: 'x' });
  add({ ok: false, error: 'OTHER', why: 'another realm\'s' });
  add({ ok: false, error: 'OTHER', identity: { why: 'the identity says' } });
  add({ ok: false, error: 'OTHER' });
  add({ ok: true, identity: { issuedHere: false, accepted: false } });
  add(holder('person', 'alice'));
  add(holder('', 'x'));
  add(holder('application', 'rp-manage', { accepted: false,
                                           issuedHere: true }));
  ['rp-manage', 'rp-read', 'rp-own', 'rp-both', 'rp-none', 'nobody']
    .forEach(function (name) {
      [null, ['ssf.read'], ['ssf.manage'], []].forEach(function (roles) {
        add(holder('application', name), { roles: roles });
      });
      add(holder('application', name), { held: false });
    });
  add(holder('application', 'rp-manage', { stored: true, issuedHere: false,
                                           fingerprint: 'AB:CD', why: '' }));
  return out;
}

function build(b) {
  const errorCodes = b.at('common/error_codes');
  const websecurity = b.at('common/websecurity');
  const rbac = b.at('admin-ui/admin_rbac');
  const module_ = b.at('ssf/ssf_auth');
  const accessLib = b.at('gnap/gnap_access');
  const helpers = b.at('common/helpers');
  let facts = {};
  let mode = MODES[0];
  let door = [];
  websecurity.doorBlocked = function () {
    return !!facts.blocked;
  };
  websecurity.doorFailed = function (_door, _req, user) {
    door.push([user, false]);
  };
  websecurity.doorSucceeded = function (_door, _req, user) {
    door.push([user, true]);
  };
  rbac.rolesOf = function () {
    return { groups: facts.admin ? [{ role: 'write' }] : [{ role: 'read' }] };
  };
  const coded = function (value) {
    if (value && value.code) {
      errorCodes.mark(value, value.code);
    }
    return value;
  };
  const real = module_.SsfAuth.defaultDeps();
  const auth = new module_.SsfAuth(Object.assign({}, real, {
    helpers: Object.assign({}, helpers, { baseUrlOf: function () {
      return BASE;
    } }),
    mode: { gatesSharedSignals: function () {
      return mode.gates;
    }, verifiesCredentials: function () {
      return mode.verifies;
    }, restrictsUnscopedPeople: function () {
      return mode.restricts;
    } },
    credentials: { verify: function () {
      const accepted = facts.password === 'ok' ||
        facts.password === 'app-password';
      return { ok: accepted, reason: facts.password,
               appPassword: facts.password === 'app-password'
                 ? { name: 'phone' } : undefined };
    } },
    dpop: { presentedAccessToken: function (_req, res) {
      const token = facts.token;
      if (!token.refused) {
        return { claims: token.claims, verified: token.verified,
                 scheme: token.dpop ? 'dpop' : 'bearer' };
      }
      const how = token.refused;
      if (how.code) {
        errorCodes.mark(res, how.code);
      }
      if (how.status) {
        Object.keys(how.headers).forEach(function (name) {
          res.set(name, how.headers[name]);
        });
        res.status(how.status)
          .send(JSON.stringify({ error: 'x',
                                 error_description: how.description }));
      }
      return null;
    } },
    scopePolicy: { declaredScopes: function (client) {
      return DECLARED[client] || null;
    } },
    loadSsfCluster: function () {
      return { gnapSpentOf: function () {
        return facts.gnap.shared ? null
          : { presented: coded(facts.gnap.presented),
              spent: 'spent' in facts.gnap ? coded(facts.gnap.spent)
                : { ok: true } };
      }, sharedStore: function () {
        return true;
      } };
    },
    loadGnapRs: function () {
      if (facts.gnap.unjudged) {
        throw new Error('no GNAP here');
      }
      return {};
    },
    loadTlsClientCertificates: function () {
      return { checkSocket: function () {
        return facts.certificate;
      }, stillHeld: function () {
        return facts.held !== false;
      } };
    },
    loadRolePermissions: function () {
      return { narrowScope: function (scope) {
        return { scope: facts.roles ? scope.split(' ').filter(function (one) {
          return facts.roles.indexOf(one) >= 0;
        }).join(' ') : scope };
      } };
    }
  }));
  const kinds = { token: tokenCases(), gnap: gnapCases(),
                  basic: basicCases(), certificate: certificateCases() };
  const cases = [];
  Object.keys(kinds).forEach(function (kind) {
    kinds[kind].forEach(function (one) {
      cases.push(Object.assign({ kind: kind }, one));
    });
  });
  const runs = [];
  cases.forEach(function (one, at) {
    SETTINGS.forEach(function (over, setting) {
      MODES.forEach(function (how, m) {
        // Every mode under the settings as they ship, one under the others.
        if (setting && m !== (at + setting) % MODES.length) {
          return;
        }
        NEEDS.forEach(function (need) {
          facts = JSON.parse(JSON.stringify(one));
          mode = how;
          door = [];
          const req = { headers: one.authorization
            ? { authorization: one.authorization } : {},
                        url: '/ssf/stream', originalUrl: '/ssf/stream',
                        socket: { authorized: 'certificate' in one,
                                  getPeerCertificate: function () {
                                    return {};
                                  } } };
          if (one.revocation) {
            req.certificateRevocation = coded(Object.assign({},
                                                            one.revocation));
          }
          b.state.audit = [];
          const answer = b.under({ over: over }, function () {
            return auth.authenticate(req, need);
          });
          runs.push([at, setting, m, need, plain(answer), door,
                     b.state.audit.slice()]);
        });
      });
    });
  });
  const covers = [];
  ACCESS.forEach(function (access) {
    WANTED.forEach(function (wanted) {
      covers.push([access, wanted, accessLib.accessCovers(access, [wanted])]);
    });
  });
  const schemes = SETTINGS.map(function (over) {
    return b.under({ over: over }, function () {
      return auth.schemesForMetadata();
    });
  });
  return { base: BASE, settings: SETTINGS, modes: MODES, declared: DECLARED,
           cases: cases, runs: runs, covers: covers, schemes: schemes };
}

module.exports = { build: build };
