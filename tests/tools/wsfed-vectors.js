// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/wsfed-vectors.js
//
// ---------------------------------------------------------------------------
// WS-FEDERATION'S PASSIVE REQUESTOR PROFILE, AS NODE ANSWERS IT (#444, phase
// 7, the `ws-federation` slice): the vectors `rust/crates/sts-ws-federation/
// tests/wsfed_vectors.rs` reads, run by `crypto-vectors.js`
// (`wsfed-node.json`) in a child of its own.
//
//   requests    passiveRequestor() and initiate() over relying parties,
//               sessions, `wauth`, `wfresh` and both modes: the screen asked
//               for, the response to issue, or the refusal and its page;
//   gate        what the issuance policy's answers come to;
//   responses   issueSignInResponse() to the page, signed with the realm's
//               RSA key, so the same BYTES;
//   parts       the token type, `wfresh`, the return address, the claims, the
//               RSTR and the pages, each over hostile and malformed input;
//   signOuts    whose session ends, the clean-ups and the pages;
//   metadata    the role, the signed document, and the realm's own
//               signature verified back;
//   rpMetadata  a relying party's document, parsed and consumed.
//
// The service is the real one. What is replaced is what holds state (the
// session, the register, the policy, consent) and the clock, which stands
// still so that two builds of one document are one document. A builder is a
// tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const NOW = Date.parse('2026-12-01T12:00:00.000Z');
const AT = NOW / 1000;
const BASE = 'https://idp.vectors.example:8443';
const PHR = 'urn:rp:one';
const SAML2 = 'urn:oasis:names:tc:SAML:2.0:assertion';

// The clock, stopped.
const RealDate = Date;
class StoppedDate extends RealDate {
  constructor(...args) {
    if (args.length) {
      super(...args);
    } else {
      super(NOW);
    }
  }

  static now() {
    return NOW;
  }
}

// What a case leaves behind: `res`, and what was recorded on it.
function response(req) {
  const res = { req: req, locals: {}, headersSent: false, sent: '',
                statusCode: 200, headers: {} };
  const chain = function (act) {
    return function (a, b) {
      act(a, b);
      return res;
    };
  };
  res.status = chain(function (code) {
    res.statusCode = code;
  });
  res.set = chain(function (name, value) {
    res.headers[String(name).toLowerCase()] = value;
  });
  res.type = chain(function (value) {
    res.headers['content-type'] = value;
  });
  res.send = chain(function (body) {
    res.sent = String(body);
  });
  res.redirect = chain(function (status, where) {
    res.location = where;
  });
  return res;
}

function objectOf(pairs) {
  const out = {};
  (pairs || []).forEach(function (pair) {
    out[pair[0]] = pair[1];
  });
  return out;
}

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

// The catalogs' English keys: a page may draw no other.
function catalogKeys(ROOT) {
  const out = [];
  ['handoff', 'wsfedErrors', 'errorPages'].forEach(function (name) {
    Object.keys(require(path.join(ROOT, 'common', 'locales', name,
                                  'en.json'))).forEach(function (key) {
      out.push(name + '.' + key);
    });
  });
  return out;
}

// A fake translator: each key and its values, so the Rust side can write
// the same strings into the page.
function translator(keys) {
  const known = new Set(keys);
  const word = function (key, vars) {
    if (!known.has(key)) {
      throw new Error('no such message: ' + key);
    }
    const said = {};
    Object.keys(vars || {}).forEach(function (name) {
      said[name] = String(vars[name]);
    });
    return '[' + key + (vars ? ' ' + JSON.stringify(said) : '') + ']';
  };
  return { html: word, text: word, lang: 'en', dir: 'ltr', locale: 'en',
           has: function (key) {
             return known.has(key);
           } };
}

const LOCAL = { kind: 'local' };
function event(amr, credential) {
  return { at: AT - 600, amr: amr, authenticated: true, authority: LOCAL,
           context: credential ? { credential: credential } : {} };
}

function sessions() {
  const user = { sub: 'urn:uuid:5d1c1f86-8a5c-4c38-9e8d-6a0b7d6c1a2e',
                 username: 'alice', given_name: 'Alice',
                 family_name: 'O\'Neil & <Co>',
                 email: 'alice@example.com' };
  const one = function (id, amr, credential, more) {
    return Object.assign({ id: id, user: user, authenticated: true,
                           authTime: AT - 600, amr: amr, acr: '', via: '',
                           events: [event(amr, credential)] }, more || {});
  };
  return {
    password: one('s-password', ['pwd'], { kind: 'password' }),
    mfa: one('s-mfa', ['pwd', 'otp', 'mfa'], { kind: 'totp' }),
    key: one('s-key', ['hwk', 'user'],
             { kind: 'webauthn', attestationTrusted: false,
               backupEligible: true }),
    hardware: one('s-hardware', ['pwd', 'hwk', 'mfa'],
                  { kind: 'webauthn', attestationTrusted: true,
                    backupEligible: false }),
    kerberos: one('s-kerberos', ['kerberos'], { kind: 'kerberos' },
                  { via: 'spnego' }),
    nobody: one('s-nobody', [], null,
                { authenticated: false,
                  user: { sub: 'urn:uuid:n', username: 'mallory&"' } })
  };
}

// The relying parties: the fields a register entry holds, whether somebody
// registered it, and the settings it answers with.
function parties() {
  const reply = 'https://rp.one.example/acs';
  const on = { 'wsfed.spInitiatedSso': true, 'wsfed.idpInitiatedSso': true,
               'wsfed.assertionLifetimeMin': 60 };
  return {
    'urn:rp:one': { registered: true, settings: on,
                    fields: { wsfedReplyUrl: [reply] } },
    'urn:rp:two': { registered: true,
                    settings: Object.assign({}, on, {
                      'wsfed.spInitiatedSso': 'TRUE',
                      'wsfed.assertionLifetimeMin': '7.5' }),
                    fields: { wsfedReplyUrl: ['https://a.example/x?y=1&z',
                                              'https://b.example/acs'],
                              wsfedSignOutUri: [
                                'https://a.example/out?x=1',
                                'https://a.example/out2'] } },
    'https://rp.example/app?a=1&b="2"': {
      registered: true, settings: on,
      fields: { wsfedReplyUrl: ['https://rp.example/in'] } },
    'urn:rp:observed': { registered: true, settings: on,
      fields: { wsfedReplyUrl: ['https://seen.example/acs'],
                appReturnAddressObserved: [
                  'wsfedReplyUrl https://seen.example/acs'] } },
    'urn:rp:mixed': { registered: true, settings: on,
      fields: { wsfedReplyUrl: ['https://seen.example/acs',
                                'https://real.example/acs'],
                appReturnAddressObserved: [
                  'wsfedReplyUrl https://seen.example/acs'] } },
    'urn:rp:none': { registered: true, settings: on, fields: {} },
    'urn:rp:script': { registered: true, settings: on,
      fields: { wsfedReplyUrl: ['javascript:alert(1)'] } },
    'urn:rp:off': { registered: true,
      settings: { 'wsfed.spInitiatedSso': false,
                  'wsfed.idpInitiatedSso': 'false',
                  'wsfed.assertionLifetimeMin': 0 },
      fields: { wsfedReplyUrl: [reply] } },
    'urn:rp:seen': { registered: false, settings: on,
      fields: { wsfedReplyUrl: [reply] } }
  };
}

// The service with its state replaced; `state` is what a case sets.
function bench(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const app = at('common/app');
  at('ldap/ldap_server');
  const sso = at('saml/saml2_sso');
  sso.registerRoutes(app);
  const mode = at('common/mode');
  const authn = at('authn/authn');
  const applications = at('common/applications');
  const errorCodes = at('common/error_codes');
  const wsfed = at('ws-federation/wsfed');
  const ErrorPage = at('common/error_page');
  const PageLocale = at('common/page_locale');
  const SsoConsent = at('common/sso_consent');
  const IssuerNames = at('common/issuer_names');
  const RedirectNotice = at('common/redirect_notice');
  const ProtocolRepeats = at('common/protocol_repeats');
  const keys = catalogKeys(ROOT);
  const T = translator(keys);
  const entries = parties();
  const state = { product: false, session: null, consent: null,
                  roleOwed: false, gate: { allowed: true }, held: false,
                  repeated: '', log: null, invents: false, multi: false,
                  reached: [], accounts: [], ended: {} };

  mode.issuesToUnregisteredApplications = function () {
    return !state.product;
  };
  mode.acceptsUnregisteredAddresses = function () {
    return !state.product;
  };
  mode.sendsWeakerThanAsked = function () {
    return !state.product;
  };
  mode.verifiesCredentials = function () {
    return state.product;
  };
  mode.inventsClaimValues = function () {
    return state.invents;
  };
  IssuerNames.registeredApplication = function (identifier) {
    const name = String(identifier || '').trim();
    return entries[name] && entries[name].registered ? name : '';
  };
  authn.roleChoiceOwed = function () {
    return state.roleOwed;
  };
  authn.holdPresentation = function () {
    state.log.held = true;
  };
  authn.multipleAccounts = function () {
    return state.multi;
  };
  authn.accountSessionsOf = function () {
    return state.reached;
  };
  authn.signedInAccounts = function () {
    return state.accounts;
  };
  SsoConsent.check = function (spec) {
    if (spec.denied) {
      return { action: 'refuse', why: 'The person said no to <' +
               spec.application + '>.' };
    }
    return state.consent || { action: 'proceed' };
  };
  SsoConsent.begin = function (spec) {
    state.log.consent = plain(spec);
    return 'CONSENT';
  };
  PageLocale.forPage = function () {
    return T;
  };
  PageLocale.translatorFor = function () {
    return T;
  };
  PageLocale.chooser = function () {
    return 'PLAIN';
  };
  ErrorPage.chooser = function () {
    return 'CHOOSER';
  };
  ErrorPage.send = function (res, spec) {
    const said = Object.assign({}, spec);
    delete said.t;
    said.diagnostics = said.diagnostics.map(function (row) {
      return { label: row.label, value: String(row.value || '') };
    });
    state.log.page = said;
  };
  RedirectNotice.holds = function () {
    return state.held;
  };
  RedirectNotice.rememberControl = function () {
    return 'REMEMBER';
  };
  RedirectNotice.cancelMarkup = function () {
    return 'CANCEL';
  };
  ProtocolRepeats.refusedOf = function () {
    return state.repeated;
  };

  const register = Object.assign(Object.create(applications), {
    get: function (name) {
      const one = entries[name];
      return one ? { identifier: name, fields: one.fields } : null;
    },
    list: function () {
      return Object.keys(entries).map(function (name) {
        return { identifier: name };
      });
    },
    settingFor: function (name, key) {
      const one = entries[name] || { settings: {
        'wsfed.spInitiatedSso': true, 'wsfed.idpInitiatedSso': true,
        'wsfed.assertionLifetimeMin': 60 } };
      return one.settings[key];
    },
    seen: function () {
      state.log.seen = true;
    }
  });
  const people = Object.create(at('saml/person_attributes'));
  people.personFor = function (user) {
    return user;
  };
  const deps = Object.assign(wsfed.WsFederation.defaultDeps(), {
    applications: register,
    personAttributes: people,
    baseUrlOf: function () {
      return BASE;
    },
    parseBody: function (req) {
      return req.body;
    },
    sessionOf: function () {
      return state.session;
    },
    notePresented: function () {
      state.log.presented = true;
    },
    noteSessionChanged: function () {
      state.log.changed = true;
    },
    endSession: function (_req, _res, sid) {
      return state.ended[sid || ''] || null;
    },
    beginAuthentication: function (spec) {
      const said = Object.assign({}, spec);
      delete said.request;
      state.log.authenticate = plain(said);
      return 'SCREEN';
    },
    gate: { ISSUANCE: { WSFED_TOKEN: 'wsfed-token' },
            check: function (asked) {
              state.log.caStepUp = !!asked.caStepUp;
              return state.gate;
            } }
  });
  class Watched extends wsfed.WsFederation {
    wsfedError(res, status, title, detail, extra) {
      state.log.refused = { code: String(errorCodes.codeOf(res) || ''),
                            status: status, title: title, detail: detail };
      return super.wsfedError(res, status, title, detail, extra);
    }
  }
  return { at: at, state: state, entries: entries, deps: deps, keys: keys,
           T: T, mode: mode, register: register, errorCodes: errorCodes,
           sso: sso, Watched: Watched, service: new Watched(deps),
           authn: authn };
}

// Runs one call from a clean state and answers what it left behind.
function watched(b, set, act) {
  Object.assign(b.state, { product: false, session: null, consent: null,
                           roleOwed: false, gate: { allowed: true },
                           held: false, repeated: '', multi: false,
                           reached: [], accounts: [], ended: {},
                           invents: false }, set || {}, { log: {} });
  const out = act(b.state.log);
  return out === undefined ? plain(b.state.log) : out;
}

function requestVectors(b, known) {
  const out = [];
  class Asked extends b.Watched {
    issueSignInResponse(_req, _res, params, _session, realm, wreply,
                        tokenType, entry) {
      b.state.log.issue = plain({
        realm: realm, wreply: wreply, tokenType: tokenType,
        path: (entry && entry.path) || '/wsfed',
        stepUps: !!(entry && entry.riskStepUp),
        params: Object.keys(params).map(function (key) {
          return [key, params[key]];
        }) });
    }

    signOut(_req, _res, _params, cleanupOnly) {
      b.state.log.signOut = { cleanupOnly: cleanupOnly };
    }

    sendPage(_res, _status, _title, _inner) {
      b.state.log.describe = true;
    }
  }
  const service = new Asked(b.deps);
  const run = function (spec) {
    const answer = watched(b, {
      product: !!spec.product, session: known[spec.session] || null,
      consent: spec.consent || null, roleOwed: !!spec.roleOwed,
      repeated: spec.repeated || ''
    }, function () {
      const req = { method: spec.body ? 'POST' : 'GET', headers: {},
                    query: objectOf(spec.query), body: objectOf(spec.body),
                    params: spec.segment === undefined
                      ? {} : { rp: spec.segment } };
      const res = response(req);
      if (spec.initiate) {
        service.initiate(req, res);
      } else {
        service.passiveRequestor(req, res);
      }
    });
    out.push(Object.assign({}, spec, { answer: answer }));
  };
  const signIn = function (pairs) {
    return [['wa', 'wsignin1.0']].concat(pairs);
  };

  // WHAT `wa` NAMES.
  ['', 'wsignin1.0', 'wsignout1.0', 'wsignoutcleanup1.0', 'wattr1.0',
   'wpseudo1.0', 'WSIGNIN1.0', ' wsignin1.0', '<script>&"'].forEach(
    function (wa) {
      run({ query: [['wa', wa]] });
    });
  run({ query: [] });
  run({ query: [['wa', 'wsignin1.0']], repeated: 'wtrealm' });
  run({ initiate: true, segment: 'urn:rp:one', query: [],
        repeated: '<wctx>' });

  // THE RELYING PARTY AND ITS ADDRESS, in both modes, by GET and by POST.
  const realms = Object.keys(b.entries).concat(['urn:rp:unknown', '',
                                                ' urn:rp:one ']);
  const replies = [null, '', 'https://rp.one.example/acs',
                   'https://seen.example/acs', 'https://evil.example/',
                   'javascript:alert(1)', '//evil.example', '/relative',
                   'HTTPS://RP.one.example/acs', ' https://rp.one.example/acs',
                   'https://', 'http://x y', 'https://b.example/acs'];
  [false, true].forEach(function (product) {
    realms.forEach(function (realm) {
      replies.forEach(function (reply) {
        const pairs = signIn([['wtrealm', realm]]).concat(
          reply === null ? [] : [['wreply', reply]]);
        run({ product: product, session: 'password', query: pairs });
      });
      run({ product: product, query: [], body: signIn([
        ['wtrealm', realm], ['wctx', 'rm=0&id=<&">\u00e9\u{1f511}']]) });
    });
  });
  // The body over the query, and names that are array indexes.
  run({ query: signIn([['wtrealm', 'urn:rp:one'], ['z', 'q'], ['7', 'x']]),
        body: [['wtrealm', 'urn:rp:two'], ['3', 'y'], ['wctx', 'b c+d']] });
  run({ query: signIn([['wtrealm', 'urn:rp:one'],
                       ['wreqptr', 'http://169.254.169.254/']]) });

  // THE SESSION, WHAT IS DEMANDED OF IT, AND HOW FRESH.
  const am = 'urn:oasis:names:tc:SAML:1.0:am:';
  const ac = 'urn:oasis:names:tc:SAML:2.0:ac:classes:';
  const demands = b.demands.concat(['', am + 'password', ac + 'Password',
    am + 'HardwareToken', am + 'X509-PKI', 'urn:x:unknown',
    '<b>&"', 'http://schemas.microsoft.com/claims/multipleauthn']);
  Object.keys(known).concat(['']).forEach(function (session) {
    Array.from(new Set(demands)).forEach(function (wauth) {
      ['', '1', 'yes'].forEach(function (marker) {
        ['', '0', '5', '30'].forEach(function (wfresh) {
          const pairs = signIn([['wtrealm', 'urn:rp:one'], ['wctx', 'c d']]);
          if (wauth) {
            pairs.push(['wauth', wauth]);
          }
          if (marker) {
            pairs.push([b.marker, marker]);
          }
          if (wfresh) {
            pairs.push(['wfresh', wfresh]);
          }
          run({ session: session, query: pairs });
        });
      });
    });
  });
  ['-1', '1.9', '9x', 'x9', ' 12 ', '+20', '0x10', '1e3', '99999999999999999',
   '10', '9'].forEach(function (wfresh) {
    ['', 'password'].forEach(function (session) {
      run({ session: session, query: signIn([['wtrealm', 'urn:rp:one'],
                                             ['wfresh', wfresh]]) });
    });
  });
  [[['whr', 'https://home.example/']], [['wfresh', '']],
   [['authn_error', 'access_denied']],
   [['authn_error', 'x'], ['authn_error_description', 'said "no" <b>']],
   [['authn_error', '']], [['tokenType', 'saml2']], [['tokenType', 'jwt']],
   [['wreq', '<t:TokenType xmlns:t="urn:t">urn:nope</t:TokenType>']],
   [['consent_error', 'denied']]].forEach(function (more) {
    [false, true].forEach(function (product) {
      const pairs = signIn([['wtrealm', 'urn:rp:one']]).concat(more);
      run({ session: 'password', product: product, query: pairs });
      run({ session: '', product: product, query: pairs });
    });
  });

  // CONSENT AND A ROLE STILL TO BE CHOSEN; and the links this identity
  // provider starts from.
  const consents = [
    { action: 'ask', decision: { remembered: false, why: 'first' } },
    { action: 'refuse', why: 'An administrator refused "it".' }];
  const starts = [{ query: signIn([['wtrealm', 'urn:rp:one'],
                                   ['wctx', 'a&b'], ['wfresh', '60']]) },
                  { initiate: true, segment: 'urn:rp:one',
                    query: [['wctx', 'a&b'], ['wfresh', '60']] }];
  starts.forEach(function (start) {
    consents.concat([null]).forEach(function (consent) {
      [false, true].forEach(function (roleOwed) {
        run(Object.assign({ session: 'mfa', consent: consent,
                            roleOwed: roleOwed }, start));
      });
    });
  });
  const links = [[], [['wctx', 'a b']], [['tokenType', 'saml2']],
                 [['tokenType', 'nope']], [['wreply', '']],
                 [['wreply', 'https://evil.example/']], [['wfresh', '0']],
                 [['wfresh', 'x']], [['trust', '1.3'], ['wctx', '']],
                 [['authn_error', 'e']], [['consent_error', 'x']],
                 [['junk', 'x'], ['wauth', am + 'password'],
                  ['sts_mechanism_retry', '1'], ['sts_risk_retry', '1'],
                  ['sts_ca_retry', '1']]];
  const segments = Object.keys(b.entries).concat(
    Object.keys(b.entries).map(b.slugOf), ['urn:rp:unknown', ' ', '',
                                           ' urn:rp:one ']);
  Array.from(new Set(segments)).forEach(function (segment) {
    ['password', ''].forEach(function (session) {
      (segment === PHR ? links : links.slice(0, 2)).forEach(function (query) {
        run({ initiate: true, session: session, segment: segment,
              query: query });
        run({ initiate: true, session: session,
              query: query.concat([['wtrealm', segment]]) });
      });
    });
  });
  return out;
}

const RESPONSE_PARAMS = [
  [['wtrealm', 'urn:rp:one'], ['wctx', 'rm=0&id=<&">']],
  [['wtrealm', 'urn:rp:one'], ['trust', '1.3']],
  [['wtrealm', 'urn:rp:one'], ['trust', '1.4'], ['wctx', '']]];

async function answered(b, known, spec) {
  const session = Object.assign({}, known[spec.session]);
  const params = objectOf(spec.params);
  const res = response({ method: 'GET', headers: {}, query: params,
                         params: {} });
  watched(b, { product: !!spec.product, session: session,
               gate: spec.gate || { allowed: true }, held: !!spec.held },
          function () {
            return null;
          });
  await b.service.issueSignInResponse(res.req, res, params, session,
    spec.realm, spec.wreply, spec.tokenType,
    spec.stepUps ? { path: '/wsfed/initiate/x', riskStepUp: true }
      : undefined);
  const said = plain(b.state.log);
  const xml = res.sent.replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&amp;/g, '&');
  const id = / (?:ID|AssertionID)="([^"]+)"/.exec(xml);
  return Object.assign({}, spec, {
    answer: Object.assign(said, { sent: res.sent,
                                  code: String(b.errorCodes.codeOf(res) ||
                                               ''),
                                  id: id ? id[1] : '',
                                  csp: res.headers[
                                    'content-security-policy'] || '',
                                  reached: session.wsfedRealms || null }) });
}

async function gateVectors(b, known) {
  const out = [];
  const answers = [
    { allowed: false, why: 'No "role" <held>.' },
    { allowed: false, why: 'Retiring.', retiring: true },
    { allowed: false, why: 'Mechanism.',
      mechanism: { allowed: ['passkey', 'piv'], secondFactor: false } },
    { allowed: false, why: 'Second.', retiring: true,
      mechanism: { allowed: ['totp'], secondFactor: true } }];
  ['second-factor', 'security-key', ''].forEach(function (factor) {
    [false, true].forEach(function (observed) {
      answers.push({ allowed: false, why: 'Risk.',
                     risk: { action: 'step-up', factor: factor,
                             observed: observed } });
    });
  });
  answers.push({ allowed: false, why: 'Risk.',
                 risk: { action: 'refuse', factor: 'x' } });
  ['mfa', 'phr', 'acr', ''].forEach(function (factor) {
    ['STS-CA-0004', 'STS-CA-0005', 'STS-CA-0002', 'STS-REG-0021', ''].forEach(
      function (code) {
        ['step-up', 'block'].forEach(function (action) {
          [true, false].forEach(function (enforced) {
            answers.push({ allowed: false, why: 'Access.',
                           conditionalAccess: { enforced: enforced,
                                                action: action,
                                                factor: factor,
                                                code: code } });
          });
        });
      });
  });
  answers.push({ allowed: false, why: 'Both.',
                 risk: { action: 'step-up', factor: 'security-key' },
                 conditionalAccess: { enforced: true, action: 'step-up',
                                      factor: 'mfa', code: 'STS-CA-0004' } });
  const markers = [[], [['sts_mechanism_retry', '1']],
                   [['sts_risk_retry', '1']], [['sts_ca_retry', '1']],
                   [['sts_mechanism_retry', '2'], ['wfresh', '5'],
                    ['wauth', b.eap[1]]]];
  for (const gate of answers) {
    for (const marker of markers) {
      for (const stepUps of [false, true]) {
        for (const session of ['password', 'nobody']) {
          out.push(await answered(b, known, {
            session: session, realm: 'urn:rp:one', gate: gate,
            wreply: 'https://rp.one.example/acs', tokenType: SAML2,
            stepUps: stepUps,
            params: [['wtrealm', 'urn:rp:one'], ['wctx', 'a&b']].concat(
              marker) }));
        }
      }
    }
  }
  return out;
}

async function responseVectors(b, known) {
  const out = [];
  const stats = b.at('common/admin_stats');
  const saml11 = b.at('ws-federation/wsfed').SAML11_TOKEN_TYPE;
  for (const session of Object.keys(known)) {
    for (const tokenType of [saml11, SAML2]) {
      for (const params of RESPONSE_PARAMS) {
        for (const wauth of ['', b.eap[0], b.eap[1]]) {
          out.push(await answered(b, known, {
            session: session, realm: 'urn:rp:one', tokenType: tokenType,
            wreply: 'https://rp.one.example/acs?a=1&b="2"',
            held: params.length === 2 && !wauth,
            params: params.concat(wauth ? [['wauth', wauth]] : []) }));
        }
      }
    }
  }
  for (const realm of ['urn:rp:two', 'urn:rp:off',
                       'https://rp.example/app?a=1&b="2"']) {
    for (const tokenType of [saml11, SAML2]) {
      out.push(await answered(b, known, {
        session: 'mfa', realm: realm, tokenType: tokenType,
        wreply: 'https://a.example/x', params: [['wtrealm', realm]] }));
    }
  }
  // A registered certificate the token cannot be encrypted to, in product.
  b.entries['urn:rp:one'].fields.samlEncryptionCertificate = 'bm90IGEgY2VydA==';
  out.push(await answered(b, known, {
    session: 'mfa', realm: 'urn:rp:one', tokenType: SAML2, product: true,
    certificates: ['bm90IGEgY2VydA=='],
    wreply: 'https://rp.one.example/acs',
    params: [['wtrealm', 'urn:rp:one']] }));
  delete b.entries['urn:rp:one'].fields.samlEncryptionCertificate;
  // A key that cannot sign: nothing is sent.
  const signer = b.at('common/helpers').STS.xmlSigner;
  const good = signer.privateKeyPem;
  signer.privateKeyPem = b.brokenKey;
  for (const tokenType of [saml11, SAML2]) {
    out.push(await answered(b, known, {
      session: 'mfa', realm: 'urn:rp:one', tokenType: tokenType,
      brokenKey: true, wreply: 'https://rp.one.example/acs',
      params: [['wtrealm', 'urn:rp:one']] }));
  }
  signer.privateKeyPem = good;
  out.forEach(function (one) {
    const profile = one.tokenType === SAML2 ? 'saml2' : 'saml11';
    one.custom = plain(stats.samlAttributes(profile, {
      subject: known[one.session].user.username, audience: one.realm }));
  });
  return out;
}

function partVectors(b, known) {
  const s = b.service;
  const saml11 = b.at('ws-federation/wsfed').SAML11_TOKEN_TYPE;
  const out = { tokenTypes: [], fresh: [], claims: [], addresses: [],
                rstrs: [], pages: [] };
  const rst = function (inner) {
    return '<t:RequestSecurityToken xmlns:t="http://schemas.xmlsoap.org/ws/' +
      '2005/02/trust">' + inner + '</t:RequestSecurityToken>';
  };
  const wreqs = [null, '', 'not xml', '<a', rst(''),
    rst('<t:TokenType>' + saml11 + '</t:TokenType>'),
    rst('<t:TokenType>' + SAML2 + '</t:TokenType>'),
    rst('<t:TokenType>\n ' + SAML2 + ' </t:TokenType>'),
    rst('<t:TokenType>urn:one</t:TokenType><t:TokenType>' + SAML2 +
        '</t:TokenType>'),
    rst('<x:TokenType xmlns:x="urn:other">' + SAML2 + '</x:TokenType>'),
    rst('<t:TokenType><![CDATA[' + SAML2 + ']]></t:TokenType>'),
    rst('<t:TokenType>' + SAML2 + '<!-- c -->x</t:TokenType>'),
    rst('<p:AppliesTo xmlns:p="urn:p"><Address>urn:other</Address>' +
        '</p:AppliesTo>'),
    '<!DOCTYPE a [<!ENTITY e "' + SAML2 + '">]>' +
      rst('<t:TokenType>&e;</t:TokenType>')];
  ['', 'saml2', 'SAML2', 'saml11', 'saml1.1', 'saml2.0', saml11, SAML2,
   'urn:oasis:names:tc:SAML:1.0:assertion', 'http://docs.oasis-open.org/' +
   'wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0', 'jwt',
   ' saml2'].forEach(function (type) {
    wreqs.forEach(function (wreq) {
      const pairs = [['wtrealm', 'urn:rp:one']]
        .concat(type ? [['tokenType', type]] : [])
        .concat(wreq === null ? [] : [['wreq', wreq]]);
      out.tokenTypes.push({ params: pairs, answer: plain(watched(b, {},
        function () {
          return s.tokenTypeFor(objectOf(pairs));
        })) });
    });
  });
  [0, AT, AT - 60, AT - 600, AT - 629.9, AT - 630, AT + 60].forEach(
    function (authTime) {
      [undefined, '', '0', '1', '10', '11', '-0', '-1', 'x', '  3', '4 5',
       '1e9', '\u00a05', '010', '9007199254740993'].forEach(
        function (wfresh) {
          out.fresh.push({ authTime: authTime,
                           wfresh: wfresh === undefined ? null : wfresh,
                           answer: s.freshEnough({ authTime: authTime,
                                                   events: [] }, wfresh) });
        });
    });
  [known.mfa.user, known.nobody.user, {}, { username: 'u', email: '' },
   { sub: 's', given_name: 'G' }].forEach(function (user) {
    ['', 'urn:m'].forEach(function (method) {
      out.claims.push({ user: user, method: method, instant: 'I',
                        answer: plain(s.claimsFor(user, method, 'I')) });
    });
  });
  const returnAddress = b.at('saml/return_address');
  const lists = [[], ['https://a.example/'],
                 ['https://a.example/', 'https://b.example/'],
                 [' https://a.example/ ', '', 'https://a.example/']];
  [false, true].forEach(function (product) {
    ['', 'https://a.example/', 'https://b.example/', ' https://a.example/',
     'https://A.example/', '<x>'].forEach(function (requested) {
      lists.forEach(function (registered) {
        lists.slice(0, 3).forEach(function (unconfirmed) {
          const spec = { requested: requested, registered: registered,
                         unconfirmed: unconfirmed,
                         attribute: 'wsfedReplyUrl', parameter: 'wreply',
                         application: 'urn:rp:"one"' };
          out.addresses.push({ product: product, spec: spec,
            answer: watched(b, { product: product }, function () {
              const answer = returnAddress.resolve(spec);
              return Object.assign(plain(answer), {
                code: String(b.errorCodes.codeOf(answer) || '') });
            }) });
        });
      });
    });
  });
  ['2005/02', '1.3'].forEach(function (trust) {
    ['', 'urn:rp:<one>&"'].forEach(function (realm) {
      [60, 0.5].forEach(function (lifetime) {
        [saml11, SAML2].forEach(function (tokenType) {
          out.rstrs.push({ trust: trust, realm: realm, lifetime: lifetime,
            tokenType: tokenType, xml: s.buildRstr(tokenType, '<x:A xmlns:x=' +
              '"urn:x">\u00e9</x:A>', realm, lifetime, trust) });
        });
      });
    });
  });
  [false, true].forEach(function (product) {
    watched(b, { product: product }, function () {
      out.pages.push({ product: product, base: BASE,
        issuer: b.at('common/issuer_names').issuer(),
        description: s.descriptionPage(BASE) });
      return null;
    });
  });
  out.shell = { bare: s.page('T <&"', '<p>x</p>'),
                worded: s.page('T <&"', '<p>x</p>', b.T) };
  out.slugs = Object.keys(b.entries).concat(['a', 'a'.repeat(64),
    'a'.repeat(65), 'a b', '\u00e9', '~._-']).map(function (name) {
    return [name, b.slugOf(name)];
  });
  return out;
}

// The two answers a route gives by itself, from the routes as registered.
function routeVectors(b) {
  const routes = {};
  const fake = Object.assign(Object.create(b.deps.app), {
    use: function () {},
    get: function (where, act) {
      routes[String(where)] = act;
    },
    post: function () {}
  });
  b.service.registerRoutes(fake);
  const ask = function (where, rp) {
    const req = { method: 'GET', headers: {}, query: {}, params: { rp: rp } };
    const res = response(req);
    watched(b, {}, function () {
      routes[where](req, res);
    });
    return { status: res.statusCode, sent: res.sent,
             code: String(b.errorCodes.codeOf(res) || '') };
  };
  return { script: ask('/wsfed/autopost.js').sent,
           missing: ['urn:rp:unknown', 'urn:rp:seen', '<b>'].map(
             function (rp) {
               return Object.assign({ rp: rp },
                                    ask('/wsfed/metadata/:rp', rp));
             }) };
}

function signOutVectors(b, known) {
  const out = [];
  const reached = {
    none: {}, one: { 'urn:rp:one': 'https://rp.one.example/acs' },
    many: { 'urn:rp:two': 'https://a.example/x',
            'urn:rp:<gone>': 'https://gone.example/?q=1&r="',
            'urn:rp:silent': '' } };
  const alice = function (which) {
    return Object.assign({}, known.password,
                         { wsfedRealms: reached[which] });
  };
  const bob = { id: 's-bob', user: { username: 'bob <&>' },
                wsfedRealms: reached.one };
  const run = function (spec, sessions) {
    const ended = {};
    sessions.forEach(function (one) {
      ended[one.id] = one;
    });
    ended[''] = sessions[0];
    const there = sessions.filter(function (one) {
      return !!(one.wsfedRealms &&
                one.wsfedRealms[objectOf(spec.params).wtrealm]);
    });
    const accounts = sessions.map(function (one, i) {
      return { key: 'k+' + i, sid: one.id };
    }).slice(spec.unlisted ? 1 : 0);
    const res = response({ method: 'GET', headers: {},
                           query: objectOf(spec.params), params: {} });
    watched(b, { multi: !!spec.multi, reached: sessions, accounts: accounts,
                 ended: ended }, function () {
      b.service.signOut(res.req, res, objectOf(spec.params),
                        !!spec.cleanupOnly);
    });
    out.push(Object.assign({}, spec, {
      sent: res.sent, csp: res.headers['content-security-policy'] || '',
      sessions: sessions.map(function (one) {
        return { id: one.id, username: one.user.username,
                 realms: Object.keys(one.wsfedRealms || {}).map(
                   function (name) {
                     return [name, one.wsfedRealms[name]];
                   }),
                 targets: b.service.cleanupTargetsFor(one) };
      }),
      there: there.map(function (one) {
        return { id: one.id, username: one.user.username };
      }),
      accounts: accounts }));
  };
  const asks = [[], [['wtrealm', 'urn:rp:one']],
                [['wtrealm', 'urn:rp:one'], ['wreply', 'https://b/?a&"']],
                [['wtrealm', 'urn:rp:one'], ['sts_signout_account', 'k+1']],
                [['wtrealm', 'urn:rp:one'], ['sts_signout_account', 'no'],
                 ['wreply', 'https://b/']]];
  const crowds = [[], [alice('none')], [alice('one')], [alice('many')],
                  [alice('one'), bob], [alice('many'), bob]];
  asks.forEach(function (params) {
    crowds.forEach(function (crowd) {
      [false, true].forEach(function (cleanupOnly) {
        [false, true].forEach(function (multi) {
          run({ params: [['wa', 'x']].concat(params), multi: multi,
                cleanupOnly: cleanupOnly }, crowd);
        });
      });
    });
  });
  run({ params: asks[1], multi: true, unlisted: true }, crowds[4]);
  return out;
}

function metadataVectors(b) {
  const helpers = b.at('common/helpers');
  const realms = b.at('common/realms');
  const published = function (list) {
    return list.map(function (one) {
      return { certPem: one.certPem, chainPem: one.chainPem || [] };
    });
  };
  const wsTrust = helpers.rebaseTo(BASE, 'ws-trust');
  const out = { base: BASE, wsTrust: wsTrust, roles: [],
                signing: published(helpers.ownXmlSigningCertificates()) };
  [false, true].forEach(function (invents) {
    watched(b, { invents: invents }, function () {
      out.roles.push({ invents: invents, xml: b.service.roleDescriptor(BASE) });
      return null;
    });
  });
  // `sts-saml` holds these inputs to Node's; here they are what the role is
  // published among.
  const direct = new b.sso.Saml2Sso(b.sso.Saml2Sso.defaultDeps());
  const doc = watched(b, {}, function () {
    return b.service.federationMetadata(BASE);
  });
  out.document = {
    base: BASE, xml: doc,
    id: /<md:EntityDescriptor[^>]* ID="([^"]+)"/.exec(doc)[1],
    idpEntityId: /entityID="([^"]+)"/.exec(doc)[1],
    signing: out.signing,
    encryption: published(helpers.ownXmlEncryptionCertificates()),
    backChannelKeys: b.at('saml/listener_keys').keyDescriptors(),
    saml11: plain(b.at('saml/saml11_sso').metadataParts(BASE, '')),
    elsewhere: b.at('common/listener_map').alternatives('saml2')
      .filter(function (one) {
        return !!one.base;
      }).map(function (one) {
        return one.base + realms.currentPrefix();
      }),
    wantAuthnRequestsSigned:
      b.at('saml/request_signature').wantsSignedRequests({}),
    pkiBase: helpers.rebaseTo(BASE, 'pki'),
    algorithmSupport: direct.algorithmSupport(),
    organization: b.at('saml/document_settings').organizationElement(BASE)
  };
  out.verified = [
    ['EntityDescriptor', doc],
    ['Assertion', doc],
    ['EntityDescriptor', doc.replace('entityID="', 'entityID="x')],
    ['EntityDescriptor', doc.replace(/<ds:Signature.*<\/ds:Signature>/, '')],
    ['EntityDescriptor', '<w>' + doc.replace(/^<\?xml[^>]*\?>\s*/, '') +
                         '</w>'],
    ['EntityDescriptor', '<a'], ['EntityDescriptor', '']
  ].map(function (row) {
    return { element: row[0], xml: row[1],
             answer: plain(b.service.verifyAssertionSignature(row[1],
                                                              row[0])) };
  });
  return out;
}

const MD = 'urn:oasis:names:tc:SAML:2.0:metadata';
const FED = 'http://docs.oasis-open.org/wsfed/federation/200706';
const XSI = 'http://www.w3.org/2001/XMLSchema-instance';

// One relying party's EntityDescriptor.
function entity(spec) {
  const o = spec || {};
  const key = function (one) {
    return '<md:KeyDescriptor' + (one.use === undefined ? '' :
      ' use="' + one.use + '"') + '><ds:KeyInfo xmlns:ds="http://www.w3.org/' +
      '2000/09/xmldsig#">' + (one.cert === undefined
        ? '<ds:KeyName>k</ds:KeyName>'
        : '<ds:X509Data><ds:X509Certificate>' + one.cert +
          '</ds:X509Certificate></ds:X509Data>') +
      '</ds:KeyInfo></md:KeyDescriptor>';
  };
  const role = '<md:RoleDescriptor xmlns:xsi="' + (o.xsi || XSI) +
    '" xmlns:fed="' + (o.fed || FED) + '" xsi:type="' +
    (o.type === undefined ? 'fed:ApplicationServiceType' : o.type) + '"' +
    ' protocolSupportEnumeration="' + (o.protocols === undefined
      ? FED + ' urn:x' : o.protocols) + '"' + (o.roleUntil
      ? ' validUntil="' + o.roleUntil + '"' : '') + '>' +
    (o.keys || []).map(key).join('') +
    (o.replies || []).map(function (one) {
      return '<fed:PassiveRequestorEndpoint><wsa:EndpointReference ' +
        'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' +
        one + '</wsa:Address></wsa:EndpointReference>' +
        '</fed:PassiveRequestorEndpoint>';
    }).join('') + '</md:RoleDescriptor>';
  return '<md:EntityDescriptor' + (o.bare ? '' : ' xmlns:md="' + MD + '"') +
    ' ID="' + (o.id || '_e') + '" entityID="' +
    (o.entityID === undefined ? 'urn:rp:one' : o.entityID) + '"' +
    (o.until ? ' validUntil="' + o.until + '"' : '') + '>' +
    (o.roles === undefined ? role : role.repeat(o.roles)) +
    '</md:EntityDescriptor>';
}

function aggregate(inner, until) {
  return '<md:EntitiesDescriptor xmlns:md="' + MD + '" ID="_a"' +
    (until ? ' validUntil="' + until + '"' : '') + '>' + inner +
    '</md:EntitiesDescriptor>';
}

async function rpMetadataVectors(b) {
  const rp = b.at('ws-federation/rp_metadata');
  const stsCrypto = b.at('common/crypto');
  const engine = b.at('common/crypto_impl/xmldsig');
  const material = b.at('common/crypto_impl/key_material');
  const kit = require('./trust_kit.js');
  const strip = function (pem) {
    return String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  };
  const signer = engine.generateKeyPair(3072, 'RP metadata');
  const other = engine.generateKeyPair(3072, 'Somebody else');
  const certs = { rsa: strip(signer.certPem), other: strip(other.certPem),
                  junk: 'bm90IGEgY2VydA==', words: 'not base64!' };
  const issuer = await kit.mint({ cn: 'CA', ca: true });
  for (const alg of ['ec-p256', 'ed25519', 'ml-kem-768']) {
    const pair = await material.generateKeyPair(alg);
    const made = await kit.mint({ cn: alg, pair: pair, issuer: issuer });
    certs[alg] = strip(made.pem);
  }
  const good = { keys: [{ use: 'encryption', cert: certs.rsa }],
                 replies: ['https://rp.one.example/in'] };
  const withs = function (more) {
    return entity(Object.assign({}, good, more));
  };
  const sign = function (xml, key) {
    return stsCrypto.signXml(xml, { privateKeyPem: key.privateKeyPem,
                                    certPem: key.certPem });
  };
  const documents = {
    'the good one': withs({}),
    'a prolog': '<?xml version="1.0" encoding="utf-8"?>\n' + withs({}),
    'nothing': '', 'white space': ' \n ', 'not XML': '<a', 'words': 'hello',
    'a DOCTYPE': '<!DOCTYPE a [<!ENTITY e "x">]>' + withs({}),
    'another root': '<md:Other xmlns:md="' + MD + '"/>',
    'no role': withs({ roles: 0 }), 'two roles': withs({ roles: 2 }),
    'another type': withs({ type: 'fed:SecurityTokenServiceType' }),
    'an unbound prefix': withs({ type: 'x:ApplicationServiceType' }),
    'a type with no prefix': withs({ type: 'ApplicationServiceType' }),
    'white space around the type':
      withs({ type: ' fed:ApplicationServiceType ' }),
    'another federation namespace': withs({ fed: 'urn:not-fed' }),
    'another xsi': withs({ xsi: 'urn:not-xsi' }),
    'no protocol': withs({ protocols: '' }),
    'another protocol': withs({ protocols: 'urn:x\turn:y' }),
    'another entityID': withs({ entityID: 'urn:rp:else' }),
    'its second wtrealm': withs({ entityID: 'https://rp.one.example/' }),
    'no entityID': withs({ entityID: '' }),
    'no key': withs({ keys: [] }),
    'a signing key only': withs({ keys: [{ use: 'signing',
                                           cert: certs.rsa }] }),
    'a key with no use': withs({ keys: [{ cert: certs.rsa }] }),
    'a key with no use after an encryption one': withs({ keys: [
      { cert: certs.other }, { use: 'encryption', cert: certs.rsa }] }),
    'two encryption keys': withs({ keys: [
      { use: 'encryption', cert: certs.rsa },
      { use: 'encryption', cert: certs.other }] }),
    'one key twice': withs({ keys: [
      { use: 'encryption', cert: certs.rsa },
      { use: 'encryption', cert: '\n ' + certs.rsa + ' ' }] }),
    'a key by name': withs({ keys: [{ use: 'encryption' }, {}] }),
    'an unusable certificate': withs({ keys: [{ use: 'encryption',
                                                cert: certs.junk }] }),
    'an unusable one with no use': withs({ keys: [{ cert: certs.junk }] }),
    'words for a certificate': withs({ keys: [{ use: 'encryption',
                                                cert: certs.words }] }),
    'an EC key': withs({ keys: [{ use: 'encryption',
                                  cert: certs['ec-p256'] }] }),
    'an Ed25519 key': withs({ keys: [{ use: 'encryption',
                                       cert: certs.ed25519 }] }),
    'an Ed25519 key with no use': withs({ keys: [{ cert: certs.ed25519 }] }),
    'an ML-KEM key': withs({ keys: [{ use: 'encryption',
                                      cert: certs['ml-kem-768'] }] }),
    'no reply': withs({ replies: [] }),
    'two replies': withs({ replies: ['https://rp.one.example/in',
                                     'https://rp.one.example/2'] }),
    'one reply twice': withs({ replies: ['https://rp.one.example/in',
                                         ' https://rp.one.example/in\n'] }),
    'unusable replies': withs({ replies: ['', '/x', 'javascript:alert(1)',
      'https://', 'ftp://x/', 'https://a b/', 'HTTPS://RP.example/in'] }),
    'an entity in an aggregate': aggregate(withs({ bare: true }) +
      withs({ bare: true, id: '_f', entityID: 'urn:rp:else' })),
    'a nested aggregate': aggregate(aggregate(withs({}))),
    'an aggregate without it': aggregate(withs({ entityID: 'urn:x' })),
    'an aggregate with it twice': aggregate(withs({}) + withs({ id: '_f' })),
    'signed': sign(withs({}), signer),
    'signed and altered': sign(withs({}), signer).replace('/in<', '/evil<'),
    'signed by another': sign(withs({}), other),
    'a signed aggregate': sign(aggregate(withs({})), signer),
    'a signed entity in an aggregate': aggregate(sign(withs({}), signer))
  };
  const later = '2027-01-01T00:00:00Z';
  const past = '2026-11-01T00:00:00Z';
  [[later], [past], ['2026-12-01T12:00:00.000Z'],
   ['2026-12-01T12:00:00.001Z'], ['2026-12-01T13:00:00+02:00'],
   ['2026-11-30'], ['2026-12-02'], ['2026-11-01T00:00:00'],
   [later, past], [past, later], [later, later, past],
   ['', '', past]].forEach(function (row, i) {
    documents['validUntil ' + i + ' ' + row.join(' ')] =
      aggregate(withs({ until: row[1] || '', roleUntil: row[2] || '' }),
                row[0]);
  });
  const names = ['urn:rp:one', 'https://rp.one.example/'];
  const parsed = Object.keys(documents).map(function (name) {
    return { name: name, xml: documents[name], names: names,
             answer: plain(rp.parse(documents[name], names)) };
  });

  const consumed = [];
  const run = function (name, xml, fields, more) {
    const o = more || {};
    const failures = [];
    let wrote = null;
    const entry = fields ? { identifier: 'urn:rp:one', fields: fields } : null;
    const deps = Object.assign(rp.WsFedRpMetadata.defaultDeps(), {
      applications: {
        get: function () {
          return entry;
        },
        consumeWsFedMetadataFields: function (_name, found) {
          wrote = plain(found);
          if (o.refuses) {
            const no = { ok: false, errors: ['It would not take it.',
                                             'Twice.'] };
            return o.refuses === 'coded'
              ? b.errorCodes.mark(no, 'STS-REG-0162') : no;
          }
          const have = [].concat(fields.wsfedReplyUrl || []);
          return { ok: true, replyUrl: !found.replyUrl ? 'none'
            : (!have.length ? 'added'
              : (have.indexOf(found.replyUrl) >= 0 ? 'present' : 'kept')) };
        }
      },
      config: { value: function () {
        return o.cap || 1048576;
      } },
      audit: { failure: function (code, row) {
        failures.push({ code: code, summary: row.summary });
      } }
    });
    const one = new rp.WsFedRpMetadata(deps);
    const answer = one.upload('urn:rp:one', xml, 'admin');
    consumed.push({ name: name, xml: xml, fields: fields, refuses:
                    o.refuses || '', cap: o.cap || 1048576,
                    wrote: wrote, failures: failures,
                    code: String(b.errorCodes.codeOf(answer) || ''),
                    answer: plain(answer) });
  };
  const wsfed = { appAllowedProtocol: ['saml2', ' wsfed '],
                  wsfedRealm: ['https://rp.one.example/', 'urn:rp:one', ' '] };
  Object.keys(documents).forEach(function (name) {
    run(name, documents[name], wsfed);
    run(name + ', with an anchor', documents[name], Object.assign({}, wsfed, {
      samlSpMetadataSigningCertificate: signer.certPem }));
  });
  const text = documents['the good one'];
  run('no entry', text, null);
  run('not WS-Federation', text, { appAllowedProtocol: 'saml2' });
  run('no protocols', text, {});
  run('an unusable anchor', documents.signed, Object.assign({}, wsfed, {
    samlSpMetadataSigningCertificate: certs.junk }));
  run('a reply it has', text, Object.assign({}, wsfed, {
    wsfedReplyUrl: ['https://rp.one.example/in'] }));
  run('another reply', text, Object.assign({}, wsfed, {
    wsfedReplyUrl: 'https://rp.one.example/old' }));
  run('refused by the register', text, wsfed, { refuses: 'coded' });
  run('refused with no code', text, wsfed, { refuses: 'plain' });
  run('too large', text, wsfed, { cap: 100 });
  run('exactly as large', '\u00e9', wsfed, { cap: 2 });
  run('one byte over', '\u00e9', wsfed, { cap: 1 });
  return { parsed: parsed, consumed: consumed, now: NOW };
}

async function build(ROOT) {
  const b = bench(ROOT);
  const helpers = b.at('common/helpers');
  const Phishing = b.at('common/phishing_resistance');
  const how = b.at('saml/document_settings').signatureOptions();
  const WsModel = b.at('ws-trust/ws_model');
  const signer = helpers.STS.xmlSigner;
  b.marker = b.at('oauth-oidc/step_up').HONOURED;
  b.slugOf = b.at('saml/saml2_sso').slugOf;
  b.eap = [Phishing.URI_PHR, Phishing.URI_PHRH];
  b.demands = WsModel.terms('wsfed.wauth').concat(b.eap);
  b.brokenKey = '-----BEGIN PRIVATE KEY-----\nAAAA\n' +
                '-----END PRIVATE KEY-----\n';
  const known = sessions();
  // Every key is made before the clock is stopped.
  const rpMetadata = await stopped(function () {
    return rpMetadataVectors(b);
  });
  return stopped(async function () {
    return {
      now: NOW, marker: b.marker, keys: b.keys, brokenKey: b.brokenKey,
      issuer: b.at('common/issuer_names').issuer(),
      skewS: Number(b.at('common/config').value('saml.clockSkewS')),
      signer: { privateKeyPem: signer.privateKeyPem, certPem: signer.certPem,
                chainPem: signer.certChainPem || [],
                sigAlg: how.sigAlg, c14nAlg: how.c14nAlg,
                policy: require('./wssec-vectors.js').policyNow(ROOT) },
      sessions: Object.keys(known).map(function (name) {
        return { name: name, record: known[name],
                 authTime: b.authn.sessionView(known[name]).authTime || 0 };
      }),
      parties: [false, true].map(function (product) {
        return watched(b, { product: product }, function () {
          return Object.keys(b.entries).map(function (name) {
            const one = b.entries[name];
            const all = b.register.returnAddressesOf(one, 'wsfedReplyUrl');
            return { identifier: name, slug: b.slugOf(name),
                     registered: one.registered, settings: one.settings,
                     signOut: one.fields.wsfedSignOutUri || [],
                     replies: { registered: all.registered,
                                unconfirmed: all.unconfirmed,
                                observed: b.register
                                  .observedReturnAddresses(one)
                                  .map(function (row) {
                                    return row.value;
                                  }) } };
          });
        });
      }),
      requests: requestVectors(b, known),
      gate: await gateVectors(b, known),
      responses: await responseVectors(b, known),
      parts: partVectors(b, known),
      routes: routeVectors(b),
      signOuts: signOutVectors(b, known),
      metadata: metadataVectors(b),
      rpMetadata: rpMetadata
    };
  });
}

// Runs `act` with the clock standing at NOW, and starts it again.
async function stopped(act) {
  global.Date = StoppedDate;
  try {
    return await act();
  } finally {
    global.Date = RealDate;
  }
}

// `bench`, `answered`, `sessions` and `stopped` are for
// `wsfed-encryption-vectors.js`, which asks the same service.
module.exports = { build: build, bench: bench, answered: answered,
                   sessions: sessions, stopped: stopped, SAML2: SAML2 };
