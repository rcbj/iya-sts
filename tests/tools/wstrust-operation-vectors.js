// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/wstrust-operation-vectors.js
//
// ---------------------------------------------------------------------------
// WHAT `POST /sts` ANSWERS, AS NODE DECIDES IT (#444, phase 7, the
// `ws-trust` slice): the `operations` member of `wstrust-node.json`, read by
// `rust/crates/sts-ws-trust/tests/operation_vectors.rs`.
//
// Each case is a body, the world it is asked of (`wstrust-credential-
// vectors.js`'s, and what the policies and the KDC answer) and Node's whole
// answer: the status, the message, the code, who is signed in, and what was
// recorded. The tokens are built and signed by the service's own builders.
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const P = require('./wstrust-protection-vectors.js');
const C = require('./wstrust-credential-vectors.js');

const SPN = /^([^@\s]+\/[^@\s]+)@([^@\s]+)$/;

// The settings and answers of a case, where it says nothing.
const FACTS = { scopes: {}, claims: {}, attributes: [], mayAct: {},
                refuse: {}, roles: {}, kdc: {}, protected: {},
                decision: {} };

// A WsTrust of the world, whose policies and stores answer as the case
// says, and record what they were asked.
function open(W, c, seen) {
  const w = W.open(c, seen);
  const at = W.at;
  const stage = W.stage;
  const facts = Object.assign({}, FACTS, c.facts);
  const helpers = W.helpers;
  const real = w.deps;
  const listed = W.applications();
  const get = function (id) {
    const one = listed.get(id);
    if (one) {
      one.fields = Object.assign({}, one.fields, {
        wstrustJwtScope: facts.scopes[id] || [],
        krb5TrustedForDelegation: (facts.trusted || []).indexOf(id) >= 0
          ? 'TRUE' : undefined });
    }
    return one;
  };
  stage.replace(global, 'Date', class extends Date {
    constructor(...given) {
      super(...(given.length ? given : [P.NOW]));
    }
  });
  stage.replace(helpers, 'keysInHsm', function () {
    return false;
  });
  stage.replace(helpers, 'xmlSignerKeyInfo', function (signer) {
    return '<ds:X509Data><ds:X509Certificate>' + P.b64(signer.certPem) +
      '</ds:X509Certificate></ds:X509Data>';
  });
  stage.replace(at('common/admin_stats'), 'samlAttributes',
                function (kind, about) {
      return facts.attributes.concat([{ name: 'asked', value: kind + ' ' +
        about.subject + ' ' + about.audience + ' ' +
        (about.application || '') }]);
    });
  const config = at('common/config');
  const value = config.value;
  stage.replace(config, 'value', function (key) {
    return key === 'saml.clockSkewS' ? facts.skew || 0
      : value.apply(config, arguments);
  });
  const Issuers = at('common/issuer_names');
  stage.replace(Issuers, 'registeredApplication', function (id) {
    return (c.registered || ['mid', W.world.service]).indexOf(id) >= 0
      ? id : '';
  });
  stage.replace(at('authn/role_selection'), 'noBrowserRefusal',
                function (asked) {
      const why = facts.roles[asked.username];
      return why ? { why: why } : null;
    });
  stage.replace(at('oauth-oidc/oauth2_bcp'), 'enabled', function () {
    return !c.development;
  });
  stage.replace(W.krb, 'settingOn', function (key) {
    return key === 'wstrust.issueKerberos' ? !c.issueOff : !c.kerberosOff;
  });
  stage.replace(W.krb, 'applicationOfTransited', function (name) {
    return name;
  });
  stage.replace(W.krb, 'isProtected', function (name) {
    return !!facts.protected[name.join('/')];
  });
  stage.replace(W.krb, 'issue', async function (spec) {
    seen.minted.push({ type: spec.valueType, subject: spec.subject.name,
      realm: spec.subject.realm || '', target: spec.target,
      transited: spec.delegationInfo
        ? spec.delegationInfo.transitedServices : [],
      forwardable: spec.forwardable, forwardTgt: spec.forwardTgt,
      pac: spec.carriedPac ? Buffer.from(spec.carriedPac).toString('base64')
        : '', seconds: spec.lifetimeSeconds });
    return facts.kdc.refuses
      ? { ok: false, errorCode: 'STS-KRB-0001', reason: facts.kdc.refuses }
      : { ok: true, token: 'QVAtUkVR', keyIdentifier: 'a2V5+/8=',
          sessionKey: { key: Buffer.from('proof key') },
          created: new Date(P.NOW - 1000), expires: new Date(P.NOW + 299000),
          servicePrincipal: spec.target.spn + '@' + spec.target.realm };
  });
  w.deps = Object.assign({}, real, {
    mode: Object.assign({}, real.mode, {
      issuesToUnregisteredApplications: function () {
        return !!c.development;
      } }),
    config: Object.assign({}, real.config, { value: function (key) {
      return key === 'wstrust.tokenLifetimeMin' ? 60
        : key === 'wstrust.maxTokenLifetimeMin' ? 480
          : key === 'wstrust.jwtAlgorithm' ? 'RS256'
            : real.config.value(key);
    } }),
    applications: Object.assign({}, listed, { get: get,
      forClientId: function (id) {
        const one = listed.forClientId(id);
        return one ? get(one.identifier) : null;
      },
      forAppliesTo: function (address) {
        const one = listed.forAppliesTo(address);
        return one ? Object.assign(get(one.identifier),
                                   { matchedAttribute: 'wstrustAppliesTo' })
          : null;
      },
      seen: function (row) {
        seen.recorded.push({ seen: row });
        return null;
      } }),
    signJwtAs: function (payload, alg, secret, options) {
      return W.crypto.signJws(payload, W.keys.realm.key, { algorithm: alg,
        keyid: 'k1', header: options.header });
    },
    userFor: function () {
      return null;
    },
    stats: Object.assign({}, real.stats, {
      jwtClaims: function (kind, about) {
        return Object.assign({ asked: [kind, about.username, about.sub,
          about.client_id, about.audience, about.application].join(' ') },
                             facts.claims);
      } }),
    scopePolicy: Object.assign({}, real.scopePolicy, {
      narrow: function (asked, clientId, how) {
        return asked === 'none' ? '' : asked + ' ' + clientId + ' ' +
          how.grant;
      } }),
    gate: Object.assign({}, real.gate, { check: function (asked) {
      seen.asked.push({ application: asked.application,
        subject: asked.subject.name, authenticated:
          asked.subject.authenticated, actor: asked.actor || '' });
      const no = facts.refuse[asked.subject.name];
      return no ? { allowed: false, why: no.why, retiring: !!no.retiring }
        : { allowed: true };
    } }),
    delegationPolicy: Object.assign({}, real.delegationPolicy, {
      mayActClaimFor: function (sub) {
        return facts.mayAct[sub] || null;
      },
      rowText: function (decision) {
        return decision.authorizedBy;
      },
      decide: function (question) {
        seen.decided.push(question);
        const app = get(question.actor);
        return Object.assign({ allowed: true, enforced: !c.development,
          refusal: '', why: '', authorizedBy: 'a rule',
          semantics: question.requested,
          intermediary: app ? app.identifier : '',
          targets: question.targets.map(function (one) {
            const to = listed.forAppliesTo(one);
            return { asked: one, application: to ? to.identifier : '' };
          }) }, facts.decision);
      } }),
    delegation: Object.assign({}, real.delegation, {
      record: function (act) {
        seen.recorded.push({ act: act });
      } })
  });
  w.oauthIssuer = function () {
    return C.ISSUER;
  };
  return w;
}

async function answer(W, bench, c) {
  const seen = { assertions: [], jwts: [], spent: [], accepted: [],
                 recorded: [], minted: [], asked: [],
                 decided: [] };
  const w = open(W, c, seen);
  try {
    const req = {};
    let doc = null;
    try {
      doc = c.unread ? null : bench.parse(c.xml);
    } catch (e) {
      throw new Error(c.name + ': ' + e.message, { cause: e });
    }
    if (doc) {
      await w.prepareMessageSignature(req, doc);
    }
    const got = await w.handleRst(c.xml, c.type || '', { base:
      c.clear ? 'http://sts.example' : C.BASE, connection: {
      signature: req.stsMessageSignature || null,
      socket: c.gate ? { authorized: true, encrypted: true,
                         getPeerCertificate: function () {
          return {};
        } } : null, revocation: null } });
    return Object.assign({ status: got.status, version: got.version,
      code: got.errorCode || '', body: got.body,
      signIn: got.signIn ? { username: got.signIn.username,
                             via: got.signIn.via, amr: got.signIn.amr }
        : null }, JSON.parse(JSON.stringify(seen)));
  } finally {
    W.close();
  }
}

// Every request, `{ name, xml }` and what the case says.
function requests(W, bench, keys, n, p) {
  const out = [];
  const add = function (name, xml, more) {
    out.push(Object.assign({ name: name, xml: xml }, more));
  };
  const MID = 'https://mid.example/';
  const alice = p.security(p.ut('alice', 'pw a'));
  const mid = p.security(p.ut('mid', 's one'));
  const types = { none: null, saml2: 'saml2', saml11: 'saml11',
                  jwt: 'jwt', unknown: 'urn:unknown',
                  ticket: n.KRB[1], 'spaced ticket': ' ' + n.KRB[2] + ' ' };
  const model = W.at('ws-trust/ws_model');
  const typed = function (type) {
    const one = types[type];
    return one === null ? '' : p.el('TokenType',
      ['saml2', 'saml11', 'jwt'].indexOf(one) >= 0
        ? model.term('wst.tokenType', one) : one);
  };
  // --- each operation, in each version and envelope ------------------------
  n.TRUST.forEach(function (trust, i) {
    [n.S11, n.S12].forEach(function (soap) {
      ['Issue', 'Renew', 'Validate', 'Cancel', 'Other'].forEach(
        function (op) {
          Object.keys(types).forEach(function (type) {
            if (soap === n.S11 && type !== 'none') {
              return;
            }
            const address = type.indexOf('ticket') >= 0
              ? 'https://svc.example/' : MID;
            add([op, type, i, soap === n.S11 ? '1.1' : '1.2'].join(' '),
                p.message(alice, p.applies(address) + typed(type), {
                  soap: soap, trust: trust, op: op }));
          });
        });
    });
  });
  add('no RequestType', p.message(alice, p.applies(MID), { type: null }));
  // --- each requester ------------------------------------------------------
  const own = { audiences: [C.ISSUER] };
  const assertion = function (name) {
    return W.crypto.signXml('<saml:Assertion xmlns:saml="urn:oasis:names:tc' +
      ':SAML:2.0:assertion" ID="_c1"><saml:Issuer>i</saml:Issuer>' +
      '<saml:Subject><saml:NameID>' + name + '</saml:NameID></saml:Subject>' +
      '<saml:Conditions><saml:AudienceRestriction><saml:Audience>' +
      own.audiences[0] + '</saml:Audience></saml:AudienceRestriction>' +
      '</saml:Conditions></saml:Assertion>',
    { privateKeyPem: keys.realm.key, certPem: keys.realm.cert });
  };
  const requesters = {
    'nobody': [''], 'a person': [alice], 'an application': [mid],
    'another person': [p.security(p.ut('bob', 'pw'))],
    'a wrong password': [p.security(p.ut('bob', 'x'))],
    'half a password': [p.security(p.ut('bob', ''))],
    'somebody unknown': [p.security(p.ut('zed', 'x'))],
    'an assertion': [p.security(assertion('alice'))],
    'an application\'s assertion': [p.security(assertion('mid'))],
    'an assertion about somebody unknown': [p.security(assertion('zed'))],
    'a JWT': [p.security(p.jwt(W.crypto.signJws({ iss: C.ISSUER,
      sub: 'urn:uuid:a', aud: C.ISSUER, exp: C.NOW_S + 60, jti: 'j' },
    keys.realm.key, { algorithm: 'RS256' })))],
    'a ticket': [p.security(p.krb(C.ticketText('alice'), 1))],
    'a service\'s ticket': [p.security(p.krb(C.ticketText('service'), 1))],
    'a partner\'s ticket': [p.security(p.krb(C.ticketText('partner'), 1))],
    'a refused ticket': [p.security(p.krb(C.ticketText('refused'), 1))],
    'a certificate': ['', { gate: { answer: { ok: true,
      identity: W.world.holders.alice } } }],
    'an application\'s certificate': ['', { gate: { answer: { ok: true,
      identity: W.world.holders.own } } }]
  };
  Object.keys(requesters).forEach(function (name) {
    const [header, more] = requesters[name];
    ['saml2', 'saml11', 'jwt', 'ticket'].forEach(function (type) {
      add('issue ' + type + ' to ' + name, p.message(header,
        p.applies(type === 'ticket' ? 'https://svc.example/' : MID) +
        typed(type)), more);
    });
    ['Renew', 'Validate', 'Cancel'].forEach(function (op) {
      add(op + ' for ' + name, p.message(header, p.applies(MID) +
        p.el(op + 'Target', p.saml2('bob', '_t')), { op: op }), more);
    });
  });
  const signed = function (by, more) {
    return bench.signed(P.request(Object.assign({ address: MID, security:
      P.token(keys[by].cert, 'x509') + P.STAMP }, more)), by,
    ['body', 'ts']);
  };
  ['alice', 'own', 'other', 'stranger'].forEach(function (by) {
    ['saml2', 'saml11', 'jwt', 'ticket'].forEach(function (type) {
      add('issue ' + type + ' to a signature by ' + by, signed(by,
        { inner: typed(type) }));
    });
  });
  add('a signed request sent again', signed('alice'), { history: 'replay' });
  add('a signed request refused by policy', signed('alice'), { facts:
    { refuse: { alice: { why: 'no' } } } });
  // --- the AppliesTo -------------------------------------------------------
  [MID, 'urn:mid', 'mid', 'mid2', 'urn:none', C.ISSUER, C.BASE + '/sts',
   'https://x/?a=1&amp;b=&lt;"\'é', ' ' + MID + ' '].forEach(function (one) {
    ['saml2', 'saml11', 'jwt'].forEach(function (type) {
      add('issue ' + type + ' for ' + one, p.message(alice, p.applies(one) +
        typed(type)));
    });
    add('validate for ' + one, p.message(alice, p.applies(one) +
      p.el('ValidateTarget', 'x'), { op: 'Validate' }));
  });
  ['', '<wsp:AppliesTo/>', '<wsp:AppliesTo> urn:mid </wsp:AppliesTo>']
    .forEach(function (one) {
      ['saml2', 'saml11', 'jwt', 'ticket'].forEach(function (type) {
        add('issue ' + type + ' with AppliesTo ' + one, p.message(alice, one +
          typed(type)));
      });
    });
  // --- the lifetime --------------------------------------------------------
  [['2026-12-22T10:00:00Z', '2026-12-22T10:00:20Z'],
   ['2026-12-22T10:00:00Z', '2026-12-22T12:30:40Z'],
   ['2026-12-22T10:00:00Z', '2027-12-22T10:00:00Z'],
   ['2026-12-22T10:00:00Z', '2026-12-22T09:00:00Z'], ['x', 'y']]
    .forEach(function (one) {
      ['saml2', 'saml11', 'jwt', 'ticket'].forEach(function (type) {
        add('lifetime ' + one.join(' to ') + ' ' + type, p.message(alice,
          p.applies(type === 'ticket' ? 'https://svc.example/' : MID) +
          typed(type) + p.el('Lifetime', '<wsu:Created>' + one[0] +
            '</wsu:Created><wsu:Expires>' + one[1] + '</wsu:Expires>')));
      });
    });
  // --- the policies, the claims and the attributes -------------------------
  const facts = {
    'refused': { refuse: { alice: { why: 'not <you> & me' } } },
    'retiring': { refuse: { alice: { why: 'going', retiring: true } } },
    'a role': { roles: { alice: 'choose one' } },
    'claims': { claims: { sub: 'x', exp: 1, act: {}, groups: ['a', 'b'],
                          client_id: 'y' },
                scopes: { mid: ['read', ' ', 'write '] },
                mayAct: { 'urn:uuid:a': { sub: 'urn:sts:client:x' } } },
    'a clock skew': { skew: 90 },
    'no scope left': { scopes: { mid: ['none'] } },
    'attributes': { attributes: [{ name: 'name', value: 'x' },
      { name: 'groups', values: ['a', 'b&c'] },
      { name: 'urn:oid:1', nameFormat: 'urn:f', friendlyName: 'fn',
        value: 'v' }] }
  };
  Object.keys(facts).forEach(function (name) {
    ['saml2', 'saml11', 'jwt', 'ticket'].forEach(function (type) {
      ['Issue', 'Renew'].forEach(function (op) {
        add(op + ' ' + type + ' with ' + name, p.message(alice,
          p.applies(type === 'ticket' ? 'https://svc.example/' : MID) +
          typed(type), { op: op }), { facts: facts[name] });
      });
    });
  });
  add('validate for somebody refused', p.message(alice, p.applies(MID) +
    p.el('ValidateTarget', 'x'), { op: 'Validate' }),
      { facts: facts.refused });
  add('a JWT with no directory', p.message(alice, p.applies(MID) +
    typed('jwt')), { noDirectory: true });
  // --- targets -------------------------------------------------------------
  const targets = {
    'nothing': '', 'text': 'x', 'an assertion': p.saml2('bob', '_t'),
    'a SAML 1.1 assertion': p.saml11('bob', '_t'),
    'an assertion naming nobody': p.saml2(null, '_t'),
    'a JWT': p.jwt('a.b.c'), 'a ticket': p.krb(C.ticketText('alice')),
    'a refused ticket': p.krb(C.ticketText('refused')),
    'a reference': p.keyId('_t')
  };
  ['Renew', 'Validate', 'Cancel'].forEach(function (op) {
    Object.keys(targets).forEach(function (name) {
      [alice, ''].forEach(function (header) {
        ['saml2', 'jwt'].forEach(function (type) {
          add(op + ' of ' + name + ' as ' + type + (header ? '' : ', nobody'),
              p.message(header, p.applies(MID) + typed(type) +
                p.el(op + 'Target', targets[name]), { op: op }));
        });
      });
    });
    add(op + ' of a ticket while they are off', p.message(alice,
      p.applies(MID) + p.el(op + 'Target', targets['a ticket']), { op: op }),
        { kerberosOff: true });
  });
  // --- a Kerberos token ----------------------------------------------------
  const ticket = function (name, inner, more, header, address) {
    add('ticket ' + name, p.message(header || alice, p.applies(address ||
      'https://svc.example/') + typed('ticket') + inner), more);
  };
  const service = W.world.service;
  ticket('while they are not issued', '', { issueOff: true });
  ticket('in the clear', '', { clear: true });
  ticket('for no service', '', {}, alice, MID);
  ticket('for a service nobody registered', '', { development: true }, alice,
         'HTTP/new.example@STS.EXAMPLE');
  ['true', 'false', '1', '0', ' TRUE '].forEach(function (one) {
    ['Forwardable', 'Delegatable'].forEach(function (name) {
      ticket(name + ' ' + one, p.el(name, one), { facts:
        { trusted: [service] } });
      ticket(name + ' ' + one + ', not trusted', p.el(name, one));
    });
  });
  ticket('of somebody protected', p.el('Delegatable', '1'), { facts:
    { trusted: [service], protected: { alice: 1 } } });
  ticket('the KDC refuses', '', { facts: { kdc: { refuses: 'no & no' } } });
  delegations(W, keys, n, p, add, typed);
  // --- what is refused before anything is decided --------------------------
  ['', 'x', '<a>', '<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'].forEach(
    function (body) {
      add('a body of ' + body, body, { unread: true, type:
        'text/xml; charset=utf-8' });
      add('a body of ' + body + ', SOAP 1.2', body, { unread: true });
    });
  add('an algorithm named', p.message(alice, p.applies(MID) +
    p.el('EncryptionAlgorithm', 'urn:x')));
  add('a signature required', p.message(alice, p.applies(MID)),
      { protected: { mid: { address: MID,
                            settings: { signRequest: true } } } });
  [n.S11, n.S12].forEach(function (soap) {
    ['Issue', 'Validate'].forEach(function (op) {
      add('a signed answer to ' + op + ' ' + soap, p.message(alice,
        p.applies(MID), { op: op, soap: soap }),
          { protected: { mid: { address: MID,
                                settings: { signResponse: true } } } });
    });
  });
  add('a request in the header, opened', bench.sealed(signed('alice',
    { headers: P.HEADERS }), [P.BODY_CONTENT], 'realm'));
  return out;
}

// Every way to ask for a token about somebody else.
function delegations(W, keys, n, p, add, typed) {
  const MID = 'https://mid.example/';
  const SVC = 'https://svc.example/';
  const sign = function (xml, by) {
    return W.crypto.signXml(xml, { privateKeyPem: keys[by || 'realm'].key,
                                   certPem: keys[by || 'realm'].cert });
  };
  const jwt = function (claims, by) {
    return p.jwt(W.crypto.signJws(Object.assign({ iss: C.ISSUER,
      sub: 'urn:uuid:b', aud: 'mid-client', exp: C.NOW_S + 60, jti: 'j9' },
    claims), keys[by || 'realm'].key, { algorithm: 'RS256' }));
  };
  const to = p.audiences(['urn:mid', ' https://x.example ']);
  const acted = { sub: 'urn:sts:client:mid-client', act: { sub: 'urn:uuid:a',
    act: { sub: '', act: { sub: 'nobody', act: { sub: 'mid2' } } } } };
  let deep = null;
  for (let i = 0; i < 70; i += 1) {
    deep = { sub: 's' + i, act: deep };
  }
  const window = function (from, until) {
    return '<saml:Conditions NotBefore="' + from + '" NotOnOrAfter="' + until +
      '"/>';
  };
  const tokens = {
    'an assertion': sign(p.saml2('bob', '_d', to)),
    'an assertion about an application': sign(p.saml2('mid2', '_d', to)),
    'an assertion that somebody acted': sign(p.saml2('bob', '_d', to +
      p.delegates([['mid2', '2026-01-01T00:00:00Z'], [' zed ']]))),
    'an assertion naming nobody': sign(p.saml2(null, '_d', to)),
    'an assertion to nobody': sign(p.saml2('bob', '_d')),
    'a SAML 1.1 assertion': sign(p.saml11('bob', '_d', '<a:Conditions>' +
      '<a:AudienceRestrictionCondition><a:Audience>urn:mid</a:Audience>' +
      '</a:AudienceRestrictionCondition></a:Conditions>' +
      p.delegates11(['mid', ' alice ']))),
    'an unsigned assertion': p.saml2('bob', '_d', to),
    'another issuer\'s assertion': sign(p.saml2('bob', '_d', to), 'other'),
    'an expired assertion': sign(p.saml2('bob', '_d', window(
      '2026-12-22T09:00:00Z', '2026-12-22T09:30:00Z'))),
    'an assertion not yet valid': sign(p.saml2('bob', '_d', window(
      '2026-12-23T09:00:00Z', '2026-12-23T09:30:00Z'))),
    'a JWT': jwt({}),
    'a JWT to several': jwt({ aud: ['urn:mid', '', 'c2'] }),
    'a JWT about an application': jwt({ sub: 'urn:sts:client:mid-client' }),
    'a JWT that somebody acted': jwt({ act: acted }),
    'a JWT that many acted': jwt({ act: deep }),
    'a JWT that names the actor': jwt({ may_act: {
      sub: 'urn:sts:client:mid-client' } }),
    'a JWT that names another actor': jwt({ may_act: { sub: 'x' } }),
    'a JWT that names the actor of an issuer': jwt({ may_act: {
      sub: 'mid-client', iss: C.ISSUER } }),
    'a JWT whose actor is text': jwt({ may_act: 'mid' }),
    'an expired JWT': jwt({ exp: C.NOW_S - 600 }),
    'another key\'s JWT': jwt({ may_act: { sub: 'mid-client' } }, 'other'),
    'another issuer\'s JWT': jwt({ iss: 'https://other.example' }),
    'a JWT about nobody': jwt({ sub: 'zed' }),
    'text that is no JWT': p.jwt('x'),
    'a ticket': p.krb(C.ticketText('alice')),
    'a proxied ticket': p.krb(C.ticketText('proxied')),
    'a proxied ticket of a service': p.krb(C.ticketText('proxiedService')),
    'a proxied ticket of nobody\'s': p.krb(C.ticketText('proxiedBlank')),
    'a forwarded ticket': p.krb(C.ticketText('forwarded')),
    'a partner\'s forwarded ticket': p.krb(C.ticketText('forwardedPartner')),
    'a refused ticket': p.krb(C.ticketText('refused')),
    'a reference': p.keyId('_ref'), 'nothing': '', 'text': 'bob'
  };
  const by = {
    'the application': p.security(p.ut('mid', 's one')),
    'a person': p.security(p.ut('alice', 'pw a')),
    'nobody': '',
    'a JWT': p.security(p.jwt(W.crypto.signJws({ iss: C.ISSUER,
      sub: 'urn:sts:client:mid-client', aud: C.ISSUER, exp: C.NOW_S + 60 },
    keys.realm.key, { algorithm: 'RS256' })))
  };
  const issued = ['saml2', 'saml11', 'jwt', 'ticket'];
  const ask = function (name, header, inner, type, more, options) {
    add(name, p.message(header, p.applies(type === 'ticket' ? SVC : MID) +
      typed(type) + inner, options), more);
  };
  ['OnBehalfOf', 'ActAs'].forEach(function (el) {
    Object.keys(tokens).forEach(function (token) {
      const inner = p.el(el, tokens[token]);
      Object.keys(by).forEach(function (who) {
        issued.forEach(function (type) {
          ask(el + ' ' + token + ' by ' + who + ' for ' + type, by[who],
              inner, type, { facts: { trusted: ['mid'] } });
        });
      });
      ask(el + ' ' + token + ' by one not trusted', by['the application'],
          inner, 'saml2');
      ask(el + ' ' + token + ' while tickets are off', by['the application'],
          inner, 'saml2', { kerberosOff: true });
      ['Renew', 'Validate', 'Cancel'].forEach(function (op) {
        ask(op + ' with ' + el + ' ' + token, by['the application'], inner,
            'saml2', {}, { op: op });
      });
    });
    const inner = p.el(el, tokens['an assertion']);
    ['may-act', 'intermediary', 'policy', 'semantics', 'authority',
     'no-target', 'unregistered-target', 'targets', 'other'].forEach(
      function (rule) {
        ask(el + ' refused by ' + rule, by['the application'], inner, 'saml2',
            { facts: { decision: { allowed: false, refusal: rule,
                                   why: 'not <you> & me' } } });
      });
    ['delegation', 'impersonation'].forEach(function (semantics) {
      issued.forEach(function (type) {
        ask(el + ' decided as ' + semantics + ' for ' + type,
            by['the application'], p.el(el, tokens['a JWT that somebody acted'
            ]), type, { facts: { decision: { semantics: semantics } } });
      });
    });
    ask(el + ' for somebody refused', by['the application'], inner, 'saml2',
        { facts: { refuse: { bob: { why: 'no' } } } });
    ask(el + ' for a role', by['the application'], inner, 'saml2',
        { facts: { roles: { bob: 'choose' } } });
    ['', p.applies('urn:none'), p.applies('mid')].forEach(function (one) {
      add(el + ' to ' + one, p.message(by['the application'], one + inner));
    });
  });
  issued.forEach(function (type) {
    ask('both elements for ' + type, by['the application'],
        p.el('ActAs', tokens['an assertion']) +
        p.el('OnBehalfOf', tokens['a JWT']), type);
  });
}

async function build(at) {
  const keys = {};
  for (const name of ['realm', 'own', 'other', 'stranger', 'alice']) {
    keys[name] = await P.certified(at, name);
  }
  keys.curve = await P.certified(at, 'curve', 'P-256');
  const stage = new P.Stage(at);
  stage.crypto = at('common/crypto');
  const world = C.worldOf(keys);
  Object.keys(world.applications).concat('HTTP/new.example@STS.EXAMPLE')
    .forEach(function (id) {
      const m = SPN.exec(id);
      if (m && world.applications[id]) {
        world.applications[id].principal = [m[1], m[2]];
      }
    });
  const proxied = function (more) {
    return Object.assign({}, world.tickets.alice, { shape: 's4u2proxy',
      transited: ['HTTP/first@STS.EXAMPLE', world.service, 'mid'] }, more);
  };
  Object.assign(world.tickets, {
    proxied: proxied({}),
    proxiedService: proxied({ name: world.service, isService: true,
      components: ['HTTP', 'svc.example'], transited: ['mid'] }),
    proxiedBlank: proxied({ transited: [] }),
    forwarded: proxied({ shape: 'forwarded', transited: [] }),
    forwardedPartner: Object.assign({}, world.tickets.partner,
                                    { shape: 'forwarded' })
  });
  const W = new C.World(at, stage, keys, world);
  const bench = new P.Bench(at, stage, keys);
  const Tool = require('./wstrust-vectors.js');
  const n = Tool.names(at('ws-trust/ws_model'));
  const cases = [];
  for (const one of requests(W, bench, keys, n, Tool.pieces(n))) {
    for (const development of [false, true]) {
      if (one.development && !development) {
        continue;
      }
      const c = Object.assign({}, one, { development: development });
      c.node = await answer(W, bench, c);
      cases.push(c);
    }
  }
  const texts = {};
  const identifiers = {};
  Object.keys(world.tickets).forEach(function (name) {
    const text = C.ticketText(name);
    texts[text] = name;
    identifiers[text] = W.krb.keyIdentifierOf(Buffer.from(text, 'base64'));
  });
  return { now: P.NOW, keys: keys, world: world, identifiers: identifiers,
           ticketTexts: texts, cases: cases };
}

module.exports = { build: build, open: open, answer: answer };
