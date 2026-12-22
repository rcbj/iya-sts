// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/gnap-flow-vectors.js
//
// ---------------------------------------------------------------------------
// WHOLE GNAP GRANTS, AS NODE CARRIES THEM (#444, phase 8): the `flows` member
// of `gnap-node.json`, built by `gnap-vectors.js`.
//
// A flow is a small world — applications, people, sessions, access types, the
// settings — and a list of steps: a request, a browser at the approval page,
// an answer, a poll, a rotation, an hour gone by. Node's own classes answer
// each step, installed over a register, a policy and a signer made here. What
// is written of a step is what it was asked, every random value it drew, what
// it answered, every row it left behind and everything it told the audit log,
// the counters and Shared Signals.
//
// The tokens are placeholders: `tokens` in the same file is about those.
//
// The walks are drawn from a seeded generator; the keys are made for each run
// and only their public halves are written. A builder is a tool, not service
// code, and logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');

const BASE = 'https://as.example';
const START = 1800000000;
const TABLES = ['grants', 'continuations', 'interactions', 'userCodes',
  'tokens', 'tokenValues', 'manageValues', 'manageHandles', 'instances',
  'userRefs', 'resources', 'biscuitRevocations'];

const SETTINGS = {
  'gnap.enabled': true, 'gnap.grantLifetimeS': 86400,
  'gnap.interactionLifetimeS': 600, 'gnap.accessTokenLifetimeS': 3600,
  'gnap.signatureMaxAgeS': 300, 'gnap.continueWaitS': 5,
  'gnap.maxPolls': 60, 'gnap.userCodeLength': 8,
  'gnap.interactionStartModes': 'redirect,app,user_code,user_code_uri',
  'gnap.finishMethods': 'redirect,push',
  'gnap.keyProofs': 'httpsig,mtls,jwsd,jws',
  'gnap.subIdFormats': 'opaque,iss_sub,email,account,uri,phone_number,' +
    'aliases',
  'gnap.assertionFormats': 'id_token,saml2',
  'gnap.tokenFormats': 'jwt-signed,jwt-encrypted,macaroon,biscuit,zcap',
  'gnap.accessTokenFormat': 'jwt-signed', 'gnap.keyRotation': true,
  'gnap.unregisteredInstances': true, 'gnap.durableTokens': false,
  'gnap.tokenManagement': true, 'gnap.tokenDerivation': true,
  'gnap.continueAfterApproval': true, 'gnap.revokeOnModify': true,
  'gnap.rememberApprovals': true, 'gnap.consentRequired': true,
  'gnap.instanceIds': true, 'gnap.introspection': true,
  'gnap.resourceRegistration': true, 'gnap.mtlsTrust': 'self-signed',
  'gnap.pushFinish': true, 'gnap.pushAllowHttp': false,
  'gnap.pushAllowedHosts': '', 'gnap.ownerApproval': false,
  'gnap.ownerApprovalLifetimeS': 600, 'gnap.ownerApprovalMaxPending': 2,
  'gnap.maxDerivationDepth': 3, 'gnap.ownerLookupCacheS': 60,
  'gnap.replayCacheSize': 10000, 'oauth2.maxRevokedJtis': 1000
};

// The access types: what the catalogue says of one, and what the policy.
const TYPES = {
  photo: { identifier: 'rs-photo', acr: [], interaction: '',
           derivableFrom: ['album'] },
  album: { identifier: 'rs-photo', acr: [], interaction: '' },
  pay: { identifier: 'rs-pay', acr: ['gold'], interaction: 'always' },
  quiet: { identifier: 'rs-photo', acr: [], interaction: 'none' },
  level: { identifier: 'rs-pay', acr: ['silver'], interaction: 'none' },
  narrow: { identifier: 'rs-photo', acr: [], interaction: '' },
  never: { identifier: 'rs-photo', acr: [], interaction: '' },
  later: { identifier: 'rs-photo', acr: [], interaction: '' },
  brief: { identifier: 'rs-photo', acr: [], interaction: '' },
  stray: { identifier: '', acr: [], interaction: '' }
};
const POLICY = {
  narrow: { verdict: 'narrow', drop: { actions: ['write'] } },
  never: { verdict: 'refuse', code: 'STS-GNAP-0861' },
  later: { verdict: 'refuse', code: 'STS-GNAP-0861', stage: 'issue' },
  brief: { verdict: 'grant', maxLifetimeS: 120 },
  quiet: { verdict: 'grant', interaction: 'none' },
  level: { verdict: 'grant', interaction: 'none', acr: ['silver'] },
  pay: { verdict: 'grant', interaction: 'always', acr: ['gold'] }
};

const PEOPLE = {
  alice: { sub: 'urn:uuid:a', email: 'alice@as.example',
           phone: '+15550100', dn: 'uid=alice,ou=people' },
  bob: { sub: 'urn:uuid:b', dn: 'uid=bob,ou=people' }
};

function sessionOf(name, acr, id) {
  return { id: id || 's-' + name + (acr ? '-' + acr : ''),
           user: { username: name }, authTime: START - 60,
           amr: ['pwd'], acr: acr || '' };
}

const SESSIONS = {};
[sessionOf('alice'), sessionOf('alice', 'silver'),
 sessionOf('alice', 'gold'), sessionOf('alice', 'phr'), sessionOf('bob'),
 sessionOf('bob', 'gold')].forEach(function (one) {
  SESSIONS[one.id] = one;
});

function copy(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

// The applications of a world, the keys of `made` on their entries.
function applicationsOf(made) {
  const member = function (key, proof) {
    return JSON.stringify({ proof: proof || 'httpsig', jwk: key.jwk });
  };
  const app = function (identifier, kinds, fields, more) {
    return Object.assign({ identifier: identifier, name: identifier,
                           kinds: kinds, allowedProtocols: ['gnap'],
                           registeredBy: 'console', fields: fields }, more);
  };
  const client = ['gnap-client'];
  const server = ['gnap-resource-server'];
  return [
    app('web', client, { gnapKey: member(made.a),
      gnapFinishUri: ['https://client.example/back',
                      'https://client.example/back?x=1'],
      gnapInstanceId: 'web-instance', oauthClientId: ['web-oauth'] },
        { name: 'The Web Client' }),
    app('trusted', client, { gnapKey: member(made.b),
      gnapSkipInteraction: 'TRUE', gnapClassId: 'trusted-class',
      gnapDisplayUri: 'https://trusted.example/' }),
    app('referred', client, { gnapKeyReference: 'ref-1',
      gnapKey: member(made.c), gnapBearerTokens: 'FALSE',
      gnapInteractionStartModes: ['redirect'] }),
    app('keyless', client, { gnapInstanceId: 'keyless-instance' }),
    app('seen', client, { gnapInstanceId: 'seen-instance',
                          gnapKey: member(made.d) }, { registeredBy: '' }),
    app('rs-photo', server, { gnapKey: member(made.r),
      gnapResourceServerUri: ['https://photo.example/api'],
      gnapInstanceId: 'rs-instance',
      gnapAccessTokenFormat: 'macaroon' }),
    app('rs-pay', server, { gnapKey: member(made.s),
      gnapResourceServerUri: ['https://pay.example'],
      gnapAllowedAccess: ['pay', 'level', 'read'] }),
    app('plain', ['oauth-client'], {}, { allowedProtocols: ['oauth2'] })
  ];
}

// One world, Node's classes installed over it.
function worldOf(at, made, changes) {
  const errorCodes = at('common/error_codes');
  const stsCrypto = at('common/crypto');
  const config = at('common/config');
  const helpers = at('common/helpers');
  const sf = at('common/structured_fields');
  const mode = at('common/mode');
  const authn = at('authn/authn');
  const redirects = at('common/redirect_notice');
  const targets = at('common/registered_targets');
  const world = { now: START, settings: Object.assign({}, SETTINGS,
                                                      changes.settings),
                  modes: Object.assign({ autoCreates: true, issues: true,
                                         addresses: true }, changes.modes),
                  apps: applicationsOf(made), people: copy(PEOPLE),
                  sessions: copy(SESSIONS) };
  (changes.apps || function () {})(world.apps);
  const opening = copy({ settings: world.settings, modes: world.modes,
                         apps: world.apps, people: world.people,
                         sessions: world.sessions });
  let draws = [];
  let events = [];
  let drawn = 0;
  let status = 0;
  const claims = new Set();
  const revoked = new Set();
  const consents = [];
  const held = {};
  const random = function (bytes) {
    let out = Buffer.alloc(0);
    while (out.length < bytes) {
      out = Buffer.concat([out, nodeCrypto.createHash('sha256')
        .update('draw' + drawn++).digest()]);
    }
    const value = out.subarray(0, bytes).toString('base64url');
    draws.push([bytes, value]);
    return value;
  };
  const value = function (key) {
    return Object.prototype.hasOwnProperty.call(world.settings, key)
      ? world.settings[key] : config.value(key);
  };
  const clock = function () {
    return world.now;
  };
  const appOf = function (id) {
    return world.apps.filter(function (one) {
      return one.identifier === id;
    })[0] || null;
  };
  const tell = function (kind, row) {
    events.push(copy([kind, row]));
  };
  const audit = {
    audit: function (row) {
      tell('audit', { action: row.action, outcome: row.outcome,
                      code: row.errorCode || '', channel: row.channel,
                      actor: row.actor || '', target: row.target || '',
                      summary: row.summary, detail: row.detail });
    },
    failure: function (code, row) {
      tell('audit', { action: '', outcome: 'failed', code: code,
                      channel: row.channel, actor: row.actor || '',
                      target: row.target || '', summary: row.summary,
                      detail: row.detail });
    }
  };
  const monitor = { record: function (application, what, detail) {
    tell('count', [application, what, detail || {}]);
  } };
  const register = Object.assign(Object.create(at('common/applications')), {
    list: function () {
      return world.apps;
    },
    get: appOf,
    registryAvailable: function () {
      return true;
    },
    seen: function (seen) {
      let app = appOf(seen.identifier);
      if (!app) {
        app = { identifier: seen.identifier, name: seen.identifier,
                kinds: seen.kind ? [seen.kind] : [], allowedProtocols: [],
                registeredBy: '', fields: {} };
        world.apps.push(app);
      }
      Object.assign(app.fields, seen.fields || {});
      tell('seen', { identifier: seen.identifier, kind: seen.kind || '',
                     fields: seen.fields || {}, counts: !!seen.counts,
                     user: seen.user || '',
                     session: seen.sessionId || seen.session || '' });
    },
    returnAddressesOf: function (app) {
      return { registered: [].concat((app && app.fields &&
                                      app.fields.gnapFinishUri) || []) };
    },
    settingFor: function (id, key) {
      return value(key);
    },
    gnapMtlsTrustFor: function () {
      return { trust: value('gnap.mtlsTrust') };
    },
    typePresentation: function (name) {
      return name === 'photo'
        ? { description: 'Your photographs', descriptions: [] }
        : { description: '', descriptions: [] };
    }
  });
  const catalogue = {
    typeOf: function (name) {
      return Object.prototype.hasOwnProperty.call(TYPES, name)
        ? TYPES[name] : null;
    },
    conformance: function (right, _entry, where) {
      return right.actions && right.actions.indexOf('strange') >= 0
        ? { kind: 'definition', problem: where + ' names an action the ' +
            'type does not define' } : { kind: '', problem: '' };
    },
    derivableFrom: function (name, types) {
      return (((TYPES[name] || {}).derivableFrom) || []).filter(
        function (one) {
          return types.indexOf(one) >= 0;
        })[0] || '';
    },
    introspectionView: function (access, server, username) {
      return { rights: access, claims: username ? { seen_by: server } : {} };
    }
  };
  const judge = function (asked) {
    return { verdicts: asked.rights.map(function (one) {
      const said = Object.assign({ verdict: 'grant', code: '', drop: {},
        interaction: 'skippable', acr: [], maxLifetimeS: null },
                                 POLICY[one.right.id]);
      const owner = one.owner || {};
      if (said.stage && said.stage !== asked.stage) {
        said.verdict = 'grant';
        said.code = '';
      }
      if (owner.known && owner.matches === false && one.approver) {
        said.verdict = 'refuse';
        said.code = 'STS-GNAP-0861';
      }
      return said;
    }) };
  };
  const gate = Object.assign(Object.create(at('common/issuance_gate')), {
    checkGnapRights: judge,
    check: function (asked) {
      const no = world.retired === asked.application;
      return no ? { allowed: false, retiring: true, why: 'it is retired' }
        : { allowed: true };
    },
    riskFactsOf: function () {
      return null;
    },
    deviceFactsOf: function () {
      return null;
    }
  });
  const meets = function (acr, session) {
    const order = ['', 'silver', 'gold', 'phr', 'phrh'];
    return order.indexOf(String(session.acr || '')) >= order.indexOf(acr);
  };
  const stepUp = { meets: meets, screenDemandFor: function (acrs) {
    return { forceMfa: acrs.indexOf('silver') >= 0,
             forceKey: acrs.indexOf('gold') >= 0 };
  } };
  const people = Object.assign(Object.create(helpers), {
    userFor: function (name) {
      const person = world.people[name] || {};
      return { username: name, sub: person.sub, email: person.email };
    },
    subjectForName: function (name) {
      return (world.people[name] || {}).sub || '';
    },
    nameForSubject: function (sub) {
      return Object.keys(world.people).filter(function (name) {
        return world.people[name].sub === sub;
      })[0] || '';
    },
    nowSec: clock, baseUrlOf: function () {
      return BASE;
    },
    rebaseTo: function (base) {
      return base;
    },
    verifyOwnCompactJws: function (token) {
      const own = /^own\.([A-Za-z0-9_-]+)$/.exec(String(token));
      if (!own) {
        throw new Error('not one of this realm\'s');
      }
      return { claims: JSON.parse(Buffer.from(own[1], 'base64url')
        .toString()) };
    }
  });
  const peerOf = function (req) {
    return req && req.peer ? { raw: Buffer.from(req.peer, 'base64') } : null;
  };
  const mtls = Object.assign(Object.create(at('oauth-oidc/mtls')), {
    peerCertificate: peerOf,
    peerVerified: function () {
      return { verified: false, error: 'SELF', why: 'nobody signed it' };
    },
    issuedIdentityOf: function () {
      return {};
    },
    presentedKeyThumbprint: function (req) {
      return req.peer ? 'spki-' + req.peer.length : '';
    }
  });
  const oauth2 = { issuerOf: function (base) {
    return base;
  }, idToken: async function (_base, asked) {
    return 'id-token-of-' + asked.username + '-for-' + asked.client_id;
  } };
  const pairwise = {
    subjectFor: function (client, sub) {
      return client === 'trusted' ? 'pair-' + sub : sub;
    },
    gnapSectorOf: function (client) {
      return 'client:' + client;
    },
    gnapOpaqueFor: function (client, sub) {
      return { id: 'opaque-' + client + '-' + sub,
               sector: 'client:' + client };
    }
  };

  // Each module answers through the instance made here while the world lasts.
  const Slot = at('common/instance_slot');
  const mine = {};
  const standing = Slot.prototype.get;
  Slot.prototype.get = function () {
    return mine[this.name] || standing.call(this);
  };
  const make = function (name, member, deps) {
    const module = at('gnap/' + name);
    const Kind = module[member];
    const instance = new Kind(Object.assign(Kind.defaultDeps(), deps));
    mine['gnap/' + name] = instance;
    return instance;
  };
  const stores = {};
  TABLES.concat(['replay']).forEach(function (name) {
    stores[name] = new Map();
  });
  const settings = { value: value };
  const store = make('gnap_store', 'GnapStore', {
    randomId: random, nowSec: clock, stores: stores,
    clusterClaims: {
      claim: async function (ask) {
        const key = ask.scope + ' ' + ask.value;
        if (world.claimsDown) {
          return { ok: false, reason: 'store', why: 'down' };
        }
        if (claims.has(key)) {
          return { ok: false, reason: 'used' };
        }
        claims.add(key);
        return { ok: true, handle: key };
      },
      release: async function (key) {
        claims.delete(key);
      }
    },
    replayBound: function () {
      return 100000;
    },
    instanceLifetime: function () {
      return value('gnap.grantLifetimeS');
    },
    instanceIdOf: function (identifier, key) {
      return 'instance-' + nodeCrypto.createHash('sha256')
        .update(identifier + ' ' + key).digest('base64url').slice(0, 20);
    }
  });
  const ownership = { directoryFacts: function (name) {
    const person = world.people[name];
    return person ? { found: true, person: true, dn: person.dn, groups: [] }
      : { found: false };
  }, config: settings, applications: register,
                      fetchPublished: async function () {
    return { ok: false, why: 'nothing is fetched here' };
  }, nowMs: function () {
    return world.now * 1000;
  } };
  make('gnap_ownership', 'GnapOwnership', ownership);
  make('gnap_rights', 'GnapRights', {
    config: settings, applications: register, gate: gate, stepUp: stepUp,
    catalogue: catalogue, audit: audit,
    scopePolicy: { isProtected: function () {
      return false;
    }, declares: function () {
      return false;
    } }
  });
  make('gnap_subject', 'GnapSubject', {
    helpers: people, config: settings,
    loadPersonAttributes: function () {
      return { personFor: function (person) {
        return person;
      } };
    },
    loadClaimAttributes: function () {
      return { catalogueValuesFor: function (name) {
        const phone = (world.people[name] || {}).phone;
        return { byLdap: phone ? { telephonenumber: { value: phone } } : {} };
      } };
    },
    loadOauth2: function () {
      return oauth2;
    },
    loadSaml2: function () {
      return { buildSamlAssertionAsync: async function (name, client, life) {
        return '<saml ' + name + ' ' + client + ' ' + life + '/>';
      } };
    },
    loadPairwise: function () {
      return pairwise;
    }
  });
  const proof = make('gnap_proof', 'GnapProof', {
    baseUrlOf: people.baseUrlOf, nowSec: clock, mtls: mtls, config: settings
  });
  make('gnap_delegation', 'GnapDelegation', {
    config: settings, applications: register,
    policy: { decide: function (asked) {
      const no = world.undelegated === asked.actor;
      return { allowed: !no, enforced: true, refusal: no ? 'authority' : '',
               why: no ? 'nobody authorized it' : '', rule: 'made' };
    }, mayActNames: function () {
      return false;
    }, rowText: function () {
      return 'the policy made here';
    } },
    register: { record: function (row) {
      tell('act', { type: row.type, outcome: row.outcome,
                    subject: row.initial.presented,
                    actor: row.intermediary.presented,
                    target: row.target.application, reason: row.reason,
                    produced: row.produced.map(function (one) {
                      return one.identifier;
                    }), note: row.note });
    } }
  });
  const approval = make('gnap_approval', 'GnapApproval', {
    nowSec: clock, config: settings, audit: audit, monitor: monitor,
    stepUp: function () {
      return stepUp;
    },
    mailUses: function () {
      return { accessRequested: function (name, mail) {
        tell('mail', [name, mail.client, mail.rights, mail.expiresMinutes]);
      } };
    }
  });
  const stats = Object.assign(Object.create(at('common/admin_stats')), {
    revoke: function (jti, why) {
      revoked.add(jti);
      tell('revoked', [jti, why]);
    },
    holderKeyOf: function (name) {
      return 'holder:' + name;
    },
    noteActivityForReview: function (name) {
      tell('active', name);
    }
  });
  const tokens = Object.assign(Object.create(at('gnap/gnap_tokens')), {
    mint: async function (format) {
      if (format === world.brokenFormat) {
        throw new Error('no key');
      }
      const minted = { value: 'tok.' + random(24) };
      if (format.indexOf('jwt') === 0) {
        minted.statusIdx = status++;
      }
      if (format === 'biscuit') {
        minted.revocationIds = ['block-' + status++];
      }
      return minted;
    },
    isRevokedJti: function (jti) {
      return revoked.has(jti);
    },
    macaroonKeyFor: function () {
      return 'a key';
    },
    // What it was asked to hold the token to is the answer.
    verify: async function (format, value, how) {
      const refused = { 'the wrong audience': 'STS-GNAP-0305' }[how.audience];
      const short = how.requiredAccess === 'too much';
      return refused || short
        ? errorCodes.mark({ ok: false, why: 'made to fail' },
                          refused || 'STS-GNAP-0308')
        : { ok: true, model: { format: format, now: how.now,
                               audience: how.audience, base: how.base,
                               key: how.presentedKey,
                               access: how.requiredAccess,
                               rs: how.rsIdentity } };
    }
  });
  const signals = {
    noteApprover: function (client, name) {
      tell('signal', ['approver', client, name]);
    },
    grantModified: function (_req, grant, rights) {
      tell('signal', ['modified', grant.id, rights]);
    },
    grantRevoked: function (_req, grant, why, by) {
      tell('signal', ['revoked', grant.id, why, by || '']);
    },
    tokenRevoked: function (_req, record, grant) {
      tell('signal', ['token', record.jti, grant ? grant.id : '']);
    }
  };
  const revocation = make('gnap_revocation', 'GnapRevocation', {
    nowSec: clock, config: settings, audit: audit, stats: stats,
    applications: register, monitor: monitor,
    loadAccountState: function () {
      return { isDisabled: function (name) {
        return !!(world.people[name] || {}).disabled;
      } };
    }
  });
  const modes = Object.assign(Object.create(mode), {
    autoCreates: function () {
      return world.modes.autoCreates;
    },
    issuesToUnregisteredApplications: function () {
      return world.modes.issues;
    },
    acceptsUnregisteredAddresses: function () {
      return world.modes.addresses;
    }
  });
  const pushes = [];
  const common = { nowSec: clock, baseUrlOf: people.baseUrlOf,
                   config: settings, helpers: people, mode: modes,
                   audit: audit, applications: register, gate: gate,
                   stats: stats, monitor: monitor, signals: signals,
                   tokens: tokens, mtls: mtls,
                   stsCrypto: Object.assign(Object.create(stsCrypto), {
                     randomString: function (_alphabet, length) {
                       return userCode(length);
                     } }) };
  const userCode = function (length) {
    const letters = random(length).toUpperCase().replace(/[^A-Z2-9]/g, 'X')
      .replace(/[IO]/g, 'Y');
    draws[draws.length - 1] = ['code', letters.slice(0, length)];
    return letters.slice(0, length);
  };
  const grants = make('gnap_grants', 'GnapGrants', Object.assign({}, common, {
    consent: {
      record: function (name, client, scopes) {
        scopes.forEach(function (scope) {
          consents.push({ username: name, client: client, scope: scope });
        });
      },
      consentsOf: function (name) {
        return consents.filter(function (one) {
          return one.username === name;
        });
      }
    },
    authorizationServers: Object.assign(Object.create(
      at('oauth-oidc/authorization_servers')), {
      capabilitiesOf: function (id, defaults) {
        return id === 'small' ? Object.assign({}, defaults, {
          key_proofs_supported: ['httpsig'], key_rotation_supported: false,
          interaction_start_modes_supported: ['user_code'],
          interaction_finish_methods_supported: undefined,
          token_formats_supported: ['zcap'],
          sub_id_formats_supported: ['email'] }) : defaults;
      }
    }),
    transport: {
      urlVerdict: function (uri) {
        return at('gnap/gnap_http').urlVerdict(uri);
      },
      addressVerdict: async function (uri) {
        return /private/.test(uri) ? { ok: false, why: 'the push address ' +
          'is not public', errorCode: 'STS-GNAP-0606' } : { ok: true };
      },
      pushFinish: async function (uri, message) {
        pushes.push({ uri: uri, message: message });
        return { ok: true };
      }
    },
    loadOauth2: function () {
      return oauth2;
    }
  }));
  grants.sendFinish = async function (grant, uri, message) {
    tell('push', [grant.id, uri, message]);
  };

  const rs = make('gnap_rs', 'GnapRs', Object.assign({}, common, {
    proof: proof, revocation: revocation }));

  // The routes, with a browser made here.
  const routes = {};
  const routeAt = function (method) {
    return function (path) {
      routes[method + ' ' + path] = arguments[arguments.length - 1];
    };
  };
  let session = null;
  const Interact = at('gnap/gnap_interact');
  const interact = make('gnap_interact', 'GnapInteract', {
    config: settings, nowSec: clock, monitor: monitor,
    parseBody: function (req) {
      return req.posted;
    },
    websecurity: Object.assign(Object.create(at('common/websecurity')), {
      attemptShared: async function () {
        return { ok: true };
      },
      succeededShared: async function () {
        return undefined;
      },
      tokenFor: function () {
        return 'csrf';
      }
    }),
    cors: { ownOrigins: function () {
      return [BASE];
    } },
    authn: {
      SESSION_COOKIE: 'x',
      cookieSession: function () {
        return { id: 'x' };
      },
      hintAccount: function () {
        return undefined;
      },
      multipleAccounts: function () {
        return false;
      },
      notePresented: function () {
        return undefined;
      },
      preferredLanguageOf: function () {
        return null;
      },
      sessionOf: function () {
        return session;
      },
      beginAuthentication: function (asked) {
        return 'signin:' + JSON.stringify(asked);
      }
    }
  });
  interact.redeemAct = async function () {
    return true;
  };
  interact.sendShell = function (res, _status, view) {
    res.shell = view || { kind: 'ask' };
    res.done();
  };
  interact.registerRoutes({ get: routeAt('GET'), post: routeAt('POST') });
  const kept = { unregistered: targets.unregistered,
                 redirect: redirects.redirect, enabled: redirects.enabled,
                 sessionById: authn.sessionById,
                 subjectForName: helpers.subjectForName };
  const applications = at('common/applications');
  kept.verifyOwn = helpers.verifyOwnCompactJws;
  kept.typePresentation = applications.typePresentation;
  kept.randomString = stsCrypto.randomString;
  const counted = at('common/admin_stats');
  kept.noted = counted.noteActivityForReview;
  counted.noteActivityForReview = stats.noteActivityForReview;
  helpers.subjectForName = people.subjectForName;
  helpers.verifyOwnCompactJws = people.verifyOwnCompactJws;
  applications.typePresentation = register.typePresentation;
  stsCrypto.randomString = function (_alphabet, length) {
    return userCode(length);
  };
  targets.unregistered = function (list) {
    return list.map(String).filter(function (one) {
      return one.indexOf('https://known.example') !== 0;
    });
  };
  redirects.redirect = function () {
    return false;
  };
  redirects.enabled = function () {
    return false;
  };
  authn.sessionById = function (id) {
    return world.sessions[id] || null;
  };

  const browse = function (method, path, asked) {
    return new Promise(function (resolve) {
      const res = { locals: {}, headersSent: false, code: 200, done:
        function () {
          resolve(res);
        } };
      ['set', 'type'].forEach(function (name) {
        res[name] = function () {
          return res;
        };
      });
      res.status = function (code) {
        res.code = code;
        return res;
      };
      res.send = function (text) {
        res.body = JSON.parse(text);
        resolve(res);
        return res;
      };
      res.redirect = function (_code, where) {
        res.location = where;
        resolve(res);
        return res;
      };
      const req = Object.assign({ method: method, query: {}, params: {},
        headers: { 'content-type': 'application/json', origin: BASE,
                   'x-csrf-token': 'csrf' } }, asked);
      routes[method + ' ' + path](req, res);
    });
  };
  // What a browser was answered, in the terms the rules are written in.
  const shown = function (res) {
    const view = res.shell || (res.body && res.body.view) || {};
    if (view.kind === 'problem' || (res.body && res.body.ok === false)) {
      return { code: errorCodes.codeOf(res) };
    }
    const where = res.location || (res.body && res.body.location) || '';
    if (where.indexOf('signin:') === 0) {
      const asked = JSON.parse(where.slice(7));
      return { next: /step_up_honoured/.test(asked.returnTo)
        ? 'step-up' : 'sign-in', key: !!asked.forceKey,
               mfa: !!asked.forceMfa, phishing: asked.phishingClass };
    }
    if (/^\/gnap\/approve\//.test(where)) {
      return { next: 'page', page: where.split('/')[3] };
    }
    if (where) {
      return { next: 'over', to: where };
    }
    if (view.kind === 'approve') {
      return { next: 'question', view: view };
    }
    return view.kind === 'done' ? { next: 'over', approved: view.approved }
      : { next: view.kind };
  };

  // Requests, signed with HTTP message signatures.
  const over = function (key, base) {
    return key.jwk.kty === 'OKP' ? nodeCrypto.sign(null, Buffer.from(base),
                                                   key.signer)
      : nodeCrypto.sign('sha256', Buffer.from(base),
                        { key: key.signer, dsaEncoding: 'ieee-p1363' });
  };
  let nonce = 0;
  const signed = function (method, url, body, how) {
    const text = body === undefined ? '' : JSON.stringify(body);
    const headers = Object.assign({ host: 'as.example' }, how.headers);
    const covered = ['"@method"', '"@target-uri"'];
    if (text) {
      headers['content-type'] = 'application/json';
      headers['content-digest'] = stsCrypto.contentDigest(text, 'sha-256');
      covered.push('"content-digest"');
    }
    if (how.token) {
      headers.authorization = 'GNAP ' + how.token;
      covered.push('"authorization"');
    }
    const request = { method: method, url: url, headers: headers,
                      body: Buffer.from(text).toString('base64') };
    if (how.peer) {
      request.peer = how.peer.toString('base64');
      return request;
    }
    const sign = function (label, key, tag, more) {
      const input = '(' + covered.concat(more).join(' ') + ');created=' +
        world.now + ';keyid="' + key.jwk.kid + '";nonce="n' + nonce++ +
        '";tag="' + tag + '"';
      const got = stsCrypto.httpSignatureBase(
        { method: method, targetUri: BASE + url, headers: headers },
        sf.member(sf.parseDictionary('x=' + input), 'x'));
      const joined = function (name, one) {
        headers[name] = (headers[name] ? headers[name] + ', ' : '') + label +
          '=' + one;
      };
      joined('signature-input', input);
      joined('signature', ':' + over(key, got.base).toString('base64') + ':');
    };
    if (how.key) {
      sign('sig1', how.key, 'gnap', []);
    }
    if (how.next) {
      sign('sig2', how.next, 'gnap-rotate',
           ['"signature";key="sig1"', '"signature-input";key="sig1"']);
    }
    return request;
  };
  const asReq = function (request) {
    return { method: request.method, url: request.url,
             originalUrl: request.url, headers: request.headers,
             peer: request.peer, query: {},
             rawBody: Buffer.from(request.body, 'base64') };
  };
  const answered = function (got) {
    if (got.ok) {
      return { status: got.status, body: got.body === undefined ? null
        : got.body };
    }
    return { code: errorCodes.codeOf(got) || got.errorCode, why: got.why,
             error: got.gnapError, status: got.status || null,
             more: got.extra && got.extra.continue ? got.extra.continue
               : null };
  };

  const steps = [];
  // Take one step, and write down everything about it.
  const step = async function (op, asked, act) {
    draws = [];
    events = [];
    const before = world.now;
    const out = await act();
    // What is sent after the answer.
    for (let turn = 0; turn < 3; turn++) {
      await new Promise(setImmediate);
    }
    const rows = {};
    TABLES.forEach(function (name) {
      rows[name] = Object.fromEntries(Array.from(stores[name].entries()));
    });
    const now = copy({ out: out, rows: rows });
    // Only the tables that changed.
    Object.keys(now.rows).forEach(function (name) {
      const text = JSON.stringify(now.rows[name]);
      if (held[name] === text) {
        delete now.rows[name];
      }
      held[name] = text;
    });
    steps.push(Object.assign({ op: op, now: before }, copy(asked), {
      draws: draws, out: now.out, rows: now.rows, events: events }));
    return now.out;
  };
  return {
    opening: opening, steps: steps, store: store, world: world,
    grants: grants, tokens: tokens, proof: proof, revocation: revocation,
    approval: approval, step: step, signed: signed, asReq: asReq,
    answered: answered, common: common, make: make, Interact: Interact,
    settings: settings,
    // The endpoints.
    create: function (body, how) {
      const request = signed('POST', (how.server ? '/' + how.server : '') +
                             '/gnap', body, how);
      return step('create', { request: request, server: how.server || '' },
        async function () {
          return answered(await grants.createGrant(asReq(request),
                                                   how.server || undefined));
        });
    },
    go: function (id, method, body, how) {
      const request = signed(method, '/gnap/continue/' + id, body, how);
      return step('continue', { request: request, id: id },
        async function () {
          return answered(await grants.continueGrant(asReq(request), id));
        });
    },
    manage: function (handle, method, body, how) {
      const request = signed(method, '/gnap/token/' + handle, body, how);
      return step('manage', { request: request, handle: handle },
        async function () {
          return answered(await grants.manageToken(asReq(request), handle));
        });
    },
    // A resource server.
    ask: function (op, body, how) {
      const request = signed('POST', op === 'introspect' ? '/gnap/introspect'
        : '/gnap/rs/resource', body, how);
      return step(op, { request: request }, async function () {
        return answered(await rs[op](asReq(request)));
      });
    },
    present: function (method, how) {
      const request = signed(method, '/thing', undefined, how);
      if (how.scheme) {
        request.headers.authorization = how.scheme;
      }
      return step('present', { request: request, demand: how.demand },
        async function () {
          const got = await rs.authenticate(asReq(request), Object.assign(
            { base: BASE }, how.demand));
          return got.ok ? { model: got.model, method: got.method,
                            jti: got.record.jti } : answered(got);
        });
    },
    // The browser.
    follow: function (mode, id) {
      return step('follow', { mode: mode, id: id }, async function () {
        return shown(await browse('GET', '/gnap/' + (mode === 'app' ? 'app'
          : 'interact') + '/:id', { params: { id: id } }));
      });
    },
    type: function (code) {
      return step('type', { code: code }, async function () {
        return shown(await browse('POST', '/gnap-api/code',
                                  { posted: { code: code } }));
      });
    },
    open: function (page, who, how) {
      session = who ? world.sessions[who] : null;
      const query = {};
      if (how === 'stepped') {
        query.step_up_honoured = '1';
      }
      if (how === 'gave-up') {
        query.authn_error = 'cancelled';
      }
      return step('open', { page: page, session: session, how: how || '' },
        async function () {
          return shown(await browse('GET', '/gnap/approve/:id',
                                    { params: { id: page }, query: query }));
        });
    },
    question: function (page, who) {
      session = who ? world.sessions[who] : null;
      return step('question', { page: page, session: session },
        async function () {
          return shown(await browse('GET', '/gnap-api/approve/:id',
                                    { params: { id: page } }));
        });
    },
    answer: function (page, who, posted) {
      session = who ? world.sessions[who] : null;
      return step('answer', { page: page, session: session, posted: posted },
        async function () {
          return shown(await browse('POST', '/gnap-api/approve/:id',
            { params: { id: page }, posted: posted }));
        });
    },
    // The portal.
    pending: function (name) {
      return step('pending', { person: name }, async function () {
        return approval.pendingFor(name);
      });
    },
    portal: function (name, who, id, posted) {
      const form = posted.form;
      const selection = Object.assign({}, posted, { form: form ? {
        value: function (key) {
          return typeof form[key] === 'string' ? form[key] : undefined;
        }, values: function (key) {
          return [].concat(form[key] || []);
        } } : undefined });
      return step('portal', { person: name, session: world.sessions[who],
                              id: id, posted: posted }, async function () {
        const got = await approval.answer(name, world.sessions[who], id,
                                          selection);
        return got.ok ? { approved: got.approved, client: got.client }
          : { code: got.code, why: got.why, ask: got.ask || null };
      });
    },
    // The rest of the service.
    tick: function (seconds) {
      world.now += seconds;
    },
    change: function (how, act) {
      return step('change', { how: how }, async function () {
        act(world);
        return null;
      });
    },
    expire: function () {
      return step('expire', {}, async function () {
        const got = grants.expireGrants();
        return got && got.detail ? got.detail : got;
      });
    },
    end: function (id, how) {
      return step('end', { id: id, how: how }, async function () {
        return grants.revokeGrantBy(store.getGrant(id), Object.assign({},
                                                                      how));
      });
    },
    endFor: function (what, value) {
      return step('end-for', { what: what, value: value },
        async function () {
          const how = { actor: 'admin', via: 'test', why: 'made to end' };
          return { person: 'endForPerson', client: 'endForClient',
                   key: 'endForClientKeyChange' }[what]
            ? revocation[{ person: 'endForPerson', client: 'endForClient',
                           key: 'endForClientKeyChange' }[what]](value, how)
            : null;
        });
    },
    restore: function () {
      Slot.prototype.get = standing;
      targets.unregistered = kept.unregistered;
      redirects.redirect = kept.redirect;
      redirects.enabled = kept.enabled;
      authn.sessionById = kept.sessionById;
      helpers.subjectForName = kept.subjectForName;
      helpers.verifyOwnCompactJws = kept.verifyOwn;
      applications.typePresentation = kept.typePresentation;
      stsCrypto.randomString = kept.randomString;
      counted.noteActivityForReview = kept.noted;
    }
  };
}

// The keys a world's applications and strangers hold.
function keysOf(made) {
  const curve = function (kid) {
    const pair = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'P-256' });
    return { jwk: Object.assign({ kid: kid, alg: 'ES256' },
                                pair.publicKey.export({ format: 'jwk' })),
             signer: pair.privateKey };
  };
  const out = { made: made };
  ['a', 'b', 'c', 'd', 'r', 's', 'new', 'next', 'other'].forEach(
    function (name) {
      out[name] = curve('kid-' + name);
    });
  return out;
}

const BACK = 'https://client.example/back';
const right = function (type, more) {
  return Object.assign({ type: type }, more);
};

// What a client asks for, drawn at random.
function askedOf(random) {
  const actions = [undefined, ['read'], ['read', 'write'], ['write'],
                   ['strange']];
  const one = function () {
    const type = random.pick(['photo', 'photo', 'photo', 'album', 'quiet',
      'pay', 'level', 'narrow', 'later', 'brief', 'never', 'stray']);
    const made = right(type, { actions: random.chance(0.04) ? actions[4]
      : actions[random.upto(4)] });
    if (made.actions === undefined) {
      delete made.actions;
    }
    if (random.chance(0.15)) {
      made.locations = random.pick([['https://photo.example/api/1'],
        ['https://known.example/x'], ['https://nobody.example/'],
        ['https://pay.example/a', 'https://photo.example/api']]);
    }
    if (random.chance(0.1)) {
      made.limits = { amount: 10, currency: 'EUR', count: 3 };
    }
    return made;
  };
  const token = function (label) {
    const out = { access: [] };
    for (let n = 1 + random.upto(2); n > 0; n--) {
      out.access.push(random.chance(0.05) ? 'ssf.read' : one());
    }
    if (label) {
      out.label = label;
    }
    if (random.chance(0.15)) {
      out.flags = ['bearer'];
    }
    return out;
  };
  return random.chance(0.2) ? [token('one'), token('two')] : token();
}

const ANSWERS = [{ interact: { start: ['redirect'] } },
  { interact: { start: ['redirect'], finish: { method: 'redirect',
    uri: BACK, nonce: 'client-nonce' } } },
  { interact: { start: ['redirect', 'app'], finish: { method: 'push',
    uri: 'https://client.example/push', nonce: 'client-nonce',
    hash_method: 'sha-512' } } },
  { interact: { start: ['user_code', 'user_code_uri'] } },
  { interact: { start: ['redirect'], finish: { method: 'redirect',
    uri: BACK + '?x=1', nonce: 'n2', hash_method: 'sha-256-128' } } },
  { interact: { start: ['nothing'] } }, {}];

// A client that walks a grant from its request to wherever it ends.
async function walk(world, keys, random) {
  const hold = [];
  const ownerQueue = world.settings.value('gnap.ownerApproval') === true;
  let tokens = [];
  const people = ['s-alice', 's-alice', 's-alice', 's-alice-gold',
                  's-alice-gold', 's-alice-silver', 's-alice-gold',
                  's-alice-phr', 's-bob', 's-bob-gold', null];
  const clients = [['web', 'a'], ['trusted', 'b'], ['web', 'a'],
                   ['new', 'new'], ['referred', 'c'], ['seen', 'd']];
  const OVER = ['STS-GNAP-0131', 'STS-GNAP-0132', 'STS-GNAP-0134',
                'STS-GNAP-0136', 'STS-GNAP-0790', 'STS-GNAP-0894'];
  const learned = function (grant, got) {
    if (hold.length > 1 && got && (got.status === 204 ||
                                   OVER.indexOf(got.code) >= 0)) {
      hold.splice(hold.indexOf(grant) >>> 0, 1);
    }
    const body = (got && got.body) || {};
    const more = body.continue || (got && got.more);
    if (more) {
      grant.id = more.uri.split('/').pop();
      grant.spent = grant.token;
      grant.token = more.access_token.value;
      grant.wait = more.wait;
    }
    if (body.interact) {
      grant.interact = body.interact;
      grant.page = null;
      grant.ref = null;
    }
    if (body.instance_id) {
      grant.instance = body.instance_id;
    }
    [].concat(body.access_token || []).forEach(function (one) {
      if (one.manage) {
        tokens.push({ value: one.value, grant: grant,
                      handle: one.manage.uri.split('/').pop(),
                      manage: one.manage.access_token.value,
                      key: grant.key });
      }
    });
  };
  const requested = async function () {
    const who = random.pick(clients);
    const grant = { key: keys[who[1]] };
    const body = Object.assign({ access_token: askedOf(random),
      client: { key: { proof: 'httpsig', jwk: grant.key.jwk } } },
                               copy(random.pick(ANSWERS)));
    if (who[0] === 'referred') {
      body.client = { key: 'ref-1' };
    }
    if (who[0] === 'web' && random.chance(0.2)) {
      body.client = 'web-instance';
    }
    if (random.chance(0.05)) {
      body.client = random.pick(['nobody', 'keyless-instance',
                                 'seen-instance']);
    }
    if (typeof body.client === 'object' && random.chance(0.2)) {
      body.client.class_id = random.pick(['web', 'rs-photo', 'none',
                                          'keyless']);
      body.client.display = { name: 'Says Who', uri: 'https://x.example/' };
    }
    if (random.chance(0.3)) {
      body.subject = { sub_id_formats: random.some(['opaque', 'iss_sub',
        'email', 'account', 'uri', 'phone_number', 'aliases']),
                       assertion_formats: random.some(['id_token',
                                                       'saml2']) };
      if (!body.subject.sub_id_formats.length) {
        body.subject.sub_id_formats = ['opaque'];
      }
      if (!body.subject.assertion_formats.length) {
        delete body.subject.assertion_formats;
      }
    }
    if (random.chance(0.3)) {
      const claims = { iss: BASE, sub: 'urn:uuid:a',
                       aud: random.pick([who[0], who[0], 'other']),
                       exp: world.world.now + random.pick([60, 60, -999]) };
      body.user = random.pick([
        { sub_ids: [{ format: 'email', email: 'alice@as.example' }] },
        { sub_ids: [{ format: 'iss_sub', iss: BASE, sub: 'urn:uuid:b' }] },
        { sub_ids: [{ format: 'iss_sub', iss: BASE, sub: 'urn:uuid:a' }] },
        { sub_ids: [{ format: 'opaque', id: 'opaque-web-urn:uuid:a' }] },
        { assertions: [{ format: 'id_token', value: 'own.' + Buffer.from(
          JSON.stringify(claims)).toString('base64url') }] }]);
    }
    if (ownerQueue && random.chance(0.6)) {
      delete body.interact;
      body.user = { sub_ids: [{ format: 'iss_sub', iss: BASE,
                                sub: random.pick(['urn:uuid:a', 'urn:uuid:a',
                                                  'urn:uuid:b']) }] };
    }
    if (body.interact && random.chance(0.1)) {
      body.interact.acr = random.pick(['phr', 'phrh']);
    }
    const how = { key: random.chance(0.03) ? keys.other : grant.key };
    if (random.chance(0.06)) {
      how.server = 'small';
    }
    if (random.chance(0.1)) {
      how.headers = { referer: 'https://client.example/start' };
    }
    const got = await world.create(body, how);
    learned(grant, got);
    if (grant.id) {
      hold.push(grant);
    }
  };
  const started = async function (grant) {
    const interact = grant.interact || {};
    const modes = Object.keys(interact).filter(function (name) {
      return ['redirect', 'app', 'user_code', 'user_code_uri'].indexOf(
        name) >= 0;
    });
    if (!modes.length) {
      return;
    }
    const mode = random.pick(modes);
    const got = mode.indexOf('user_code') === 0
      ? await world.type((interact.user_code || interact.user_code_uri.code)
        .toLowerCase().replace(/^(...)/, '$1-'))
      : await world.follow(mode, interact[mode].split('/').pop());
    grant.page = got.page || grant.page;
  };
  const visited = async function (grant) {
    if (!grant.page) {
      await started(grant);
    }
    if (!grant.page) {
      return undefined;
    }
    const who = random.pick(people);
    const how = random.pick(['', '', '', 'stepped', 'gave-up']);
    const opened = await world.open(grant.page, who,
                                    random.chance(0.6) ? '' : how);
    finished(grant, opened);
    const asked = await world.question(grant.page, who);
    if (!asked.view) {
      return undefined;
    }
    const boxes = [];
    const posted = { action: random.chance(0.8) ? 'allow' : 'deny',
                     shown: random.chance(0.95) ? asked.view.shown : 'old' };
    asked.view.tokens.forEach(function (token) {
      token.rights.forEach(function (one) {
        if (random.chance(0.85)) {
          boxes.push(one.field);
        }
        if (one.limits && random.chance(0.6)) {
          const at = 'lim_' + one.field + '_';
          posted[at + 'amount'] = random.pick(['5', '10', '11', 'x', '2.50']);
          posted[at + 'count'] = random.pick(['1', '3', '4']);
        }
      });
    });
    posted.right = boxes.length === 1 ? boxes[0] : boxes;
    if (random.chance(0.6)) {
      posted.subject = 'yes';
    }
    if (random.chance(0.04)) {
      Object.assign(posted, random.pick([{ lim_x: '1' }, { extra: 'x' },
        { action: 'maybe' }, { lim_t0r0_amount: 'x'.repeat(300) }]));
    }
    finished(grant, await world.answer(grant.page, who, posted));
    if (random.chance(0.2)) {
      await world.answer(grant.page, who, posted);
    }
    return undefined;
  };
  const finished = function (grant, got) {
    if (got && got.next === 'over') {
      grant.page = null;
      grant.interact = null;
    }
    const to = got && got.to ? new URL(got.to) : null;
    if (to) {
      grant.ref = to.searchParams.get('interact_ref');
      return;
    }
    world.steps[world.steps.length - 1].events.forEach(function (event) {
      if (event[0] === 'push') {
        grant.ref = event[1][2].interact_ref;
      }
    });
  };
  const continued = async function (grant) {
    if (random.chance(0.85)) {
      world.tick((random.chance(0.05) ? 700 : random.pick([0, 1, 20])) +
                 (grant.wait || 0));
    }
    const how = { key: random.chance(0.05) ? keys.other : grant.key,
                  token: random.chance(0.05) && grant.spent ? grant.spent
                    : grant.token };
    const kind = random.upto(10);
    if (kind === 0 && random.chance(0.5)) {
      learned(grant, await world.go(grant.id, 'DELETE', undefined, how));
      return;
    }
    if (kind < 3) {
      const body = random.pick([{ access_token: askedOf(random) },
        { access_token: { access: [right('photo', { actions: ['read'] })] } },
        { subject: { sub_id_formats: ['email'] } }]);
      learned(grant, await world.go(grant.id, 'PATCH', Object.assign({},
        body, copy(random.pick(ANSWERS))), how));
      return;
    }
    const body = grant.ref && random.chance(0.9)
      ? { interact_ref: random.chance(0.08) ? 'wrong' : grant.ref }
      : undefined;
    learned(grant, await world.go(grant.id, 'POST', body, how));
    if (random.chance(0.1)) {
      await world.go(grant.id, 'POST', body, how);
    }
  };
  const managed = async function () {
    const token = random.pick(tokens);
    if (random.chance(0.3)) {
      world.tick(random.pick([1, 100]));
    }
    if (random.chance(0.2)) {
      await world.manage(token.handle, 'DELETE', undefined,
                         { key: token.key, token: token.manage });
      return;
    }
    const next = random.chance(0.3) ? random.pick([keys.next, keys.other])
      : null;
    const got = await world.manage(token.handle, 'POST',
      next ? { key: { proof: 'httpsig', jwk: next.jwk } } : undefined,
      { key: token.key, token: token.manage, next: next });
    if (got.body) {
      const one = got.body.access_token;
      Object.assign(token, { value: one.value, manage:
        one.manage.access_token.value, key: next || token.key,
                             handle: one.manage.uri.split('/').pop() });
      if (next) {
        token.grant.key = next;
      }
    }
  };
  const derived = async function () {
    const token = random.pick(tokens);
    const body = { existing_access_token: random.chance(0.1) ? 'nothing'
      : token.value, access_token: random.chance(0.6)
      ? { access: [right(random.pick(['photo', 'album', 'pay']),
                         { actions: ['read'] })] } : askedOf(random),
                   client: { key: { proof: 'httpsig', jwk: keys.r.jwk } } };
    delete body.access_token.label;
    learned({ key: keys.r }, await world.create(body, { key: keys.r }));
  };
  const owned = async function () {
    const name = random.pick(['alice', 'alice', 'bob']);
    const waiting = await world.pending(name);
    if (!waiting.length) {
      return;
    }
    const one = random.pick(waiting);
    const name_ = random.chance(0.05) ? 'bob' : name;
    const ticked = [];
    one.tokens.forEach(function (token, t) {
      token.access.forEach(function (_right, r) {
        if (random.chance(0.85)) {
          ticked.push('t' + t + 'r' + r);
        }
      });
    });
    await world.portal(name_, 's-' + name_ + random.pick(['', '-gold']),
                       one.id, { approve: random.chance(0.8), ticked: ticked,
                                 subject: random.chance(0.4),
                                 shown: random.chance(0.95) ? one.shown
                                   : 'old',
                                 form: random.chance(0.4)
                                   ? { lim_t0r0_count: '2' } : undefined });
  };
  const served = async function () {
    const by = random.chance(0.9) ? keys.r : keys.s;
    const how = { key: random.chance(0.04) ? keys.other : by };
    const server = random.pick([{ key: { proof: 'httpsig', jwk: by.jwk } },
      { key: { proof: 'httpsig', jwk: by.jwk } }, 'rs-instance']);
    const kind = random.upto(5);
    if (kind === 0) {
      const access = random.pick([[right('photo', { identifier: 'p1',
        actions: ['read'] })], [right('pay')], ['read'],
        [right('photo', { identifier: 'p1' }), right('album')], []]);
      const body = { access: access, resource_server: server };
      if (random.chance(0.3)) {
        body.token_formats_supported = random.pick([['macaroon', 'zcap'],
          ['zcap', 'macaroon'], ['none'], []]);
      }
      if (random.chance(0.3)) {
        body.token_introspection_required = random.chance(0.7);
      }
      if (random.chance(0.3)) {
        body.resource_owners = { p1: random.pick(['uid=alice,ou=people',
          'uid=nobody,ou=people', 'text']) };
      }
      await world.ask('register', body, how);
      if (random.chance(0.4)) {
        await world.ask('register', body, how);
      }
      return;
    }
    if (!tokens.length) {
      return;
    }
    const token = random.pick(tokens);
    if (kind < 3) {
      const body = { access_token: random.chance(0.05) ? 'nothing'
        : token.value, resource_server: server };
      if (random.chance(0.3)) {
        body.proof = random.pick(['httpsig', 'httpsig', 'mtls']);
      }
      if (random.chance(0.3)) {
        body.access = random.pick([[right('photo', { actions: ['read'] })],
          [right('album')], [right('pay')]]);
      }
      await world.ask('introspect', body, how);
      return;
    }
    const demand = random.pick([{}, {}, { audience: 'rs-photo' },
      { audience: 'the wrong audience' }, { requiredAccess: 'too much' },
      { requiredAccess: [right('photo')] }]);
    const scheme = random.pick([undefined, undefined, undefined,
      'Bearer ' + token.value, 'bearer  ' + token.value, 'gnap ' +
      token.value, 'GNAP', 'Basic x', 'GNAP nothing', 'GNAP a b']);
    await world.present(random.pick(['GET', 'POST']), { key:
      random.chance(0.08) ? keys.other : token.key, token: token.value,
                                                       scheme: scheme,
                                                       demand: demand });
  };
  const elsewhere = async function () {
    const kind = random.upto(13);
    const grant = random.pick(hold);
    if (kind === 0) {
      await world.change({ disabled: 'alice' }, function (now) {
        now.people.alice.disabled = true;
      });
    } else if (kind === 1) {
      await world.change({ gone: 'web' }, function (now) {
        now.apps = now.apps.filter(function (one) {
          return one.identifier !== 'web';
        });
      });
    } else if (kind === 2) {
      await world.change({ retired: 'trusted' }, function (now) {
        now.retired = 'trusted';
      });
    } else if (kind === 3) {
      await world.end(grant.id, random.pick([
        { by: 'administrator', actor: 'root', via: 'console' },
        { by: 'person', actor: 'alice', via: 'portal' },
        { by: 'system', actor: 'job', via: 'job', why: 'made to end' }]));
    } else if (kind === 4) {
      await world.endFor('person', 'holder:alice');
    } else if (kind === 5) {
      await world.endFor('client', 'web');
    } else if (kind === 6) {
      await world.change({ rekeyed: 'web', to: keys.other.jwk },
        function (now) {
          now.apps.forEach(function (one) {
            if (one.identifier === 'web') {
              one.fields.gnapKey = JSON.stringify({ proof: 'httpsig',
                                                    jwk: keys.other.jwk });
              delete one.fields.gnapKeyIdentity;
            }
          });
        });
      await world.endFor('key', 'web');
    } else if (kind === 7) {
      await world.change({ claimsDown: true }, function (now) {
        now.claimsDown = true;
      });
      for (let n = 0; n < 3; n++) {
        await (random.chance(0.5) ? continued(grant) : visited(grant));
        if (tokens.length) {
          await managed();
        }
      }
      await world.change({ claimsDown: false }, function (now) {
        now.claimsDown = false;
      });
    } else if (kind === 8) {
      await world.change({ brokenFormat: 'jwt' }, function (now) {
        now.brokenFormat = 'jwt';
      });
    } else if (kind === 9) {
      const id = random.pick(['rs-photo', 'photo', 'web']);
      await world.change({ undelegated: id }, function (now) {
        now.undelegated = id;
      });
    } else {
      if (random.chance(0.5)) {
        world.tick(random.pick([700, 90000]));
      }
      await world.expire();
    }
  };
  await requested();
  for (let n = 10 + random.upto(16); n > 0; n--) {
    const grant = !hold.length ? null
      : random.chance(0.7) ? hold[hold.length - 1] : random.pick(hold);
    const kind = random.upto(24);
    if (tokens.length && random.chance(0.35)) {
      await served();
    } else if (kind % 2 && ownerQueue) {
      await owned();
    } else if (!grant || kind < 2) {
      await requested();
    } else if (kind < 12) {
      if (!grant.ref) {
        await visited(grant);
      }
    } else if (kind < 18) {
      await continued(grant);
    } else if (kind < 20 && tokens.length) {
      await managed();
    } else if (kind < 21 && tokens.length) {
      await derived();
    } else if (kind < 22) {
      await owned();
    } else if (kind < 23) {
      await served();
      await served();
    } else {
      await elsewhere();
    }
  }
}

const VARIANTS = [{}, {}, {}, { settings: { 'gnap.ownerApproval': true } },
  { settings: { 'gnap.ownerApproval': true, 'gnap.maxPolls': 3 } },
  { settings: { 'gnap.consentRequired': false } },
  { modes: { autoCreates: false, issues: false, addresses: false } },
  { modes: { autoCreates: false, issues: false, addresses: false },
    settings: { 'gnap.unregisteredInstances': false,
                'gnap.ownerApproval': true } },
  { settings: { 'gnap.durableTokens': true, 'gnap.keyRotation': false } },
  { settings: { 'gnap.continueAfterApproval': false } },
  { settings: { 'gnap.introspection': false } },
  { settings: { 'gnap.resourceRegistration': false } },
  { settings: { 'gnap.tokenManagement': false,
                'gnap.tokenDerivation': false } },
  { settings: { 'gnap.instanceIds': false, 'gnap.pushFinish': false,
                'gnap.rememberApprovals': false } },
  { settings: { 'gnap.accessTokenFormat': 'biscuit',
                'gnap.grantLifetimeS': 1800, 'gnap.maxPolls': 2 } }];

const HASHES = ['sha-256', 'sha-256-128', 'sha-256-120', 'sha-256-96',
  'sha-256-64', 'sha-256-32', 'sha-384', 'sha-512', 'sha3-224', 'sha3-256',
  'sha3-384', 'sha3-512', 'blake2s-256', 'blake2b-512'];

async function build(at, tools) {
  const keys = keysOf(tools.made);
  const flows = [];
  for (let n = 0; n < 1200; n++) {
    const variant = VARIANTS[n % VARIANTS.length];
    const world = worldOf(at, keys, variant);
    try {
      await walk(world, keys, tools.generator(9635 + n));
    } finally {
      world.restore();
    }
    flows.push({ n: n, world: world.opening, steps: world.steps });
  }
  const world = worldOf(at, keys, {});
  world.restore();
  const hashes = HASHES.map(function (method) {
    const parts = ['a', 'b', 'c', BASE + '/gnap'];
    const named = method.indexOf('sha-') === 0 ? '' : method;
    let digest = null;
    if (named) {
      digest = nodeCrypto.createHash(named.replace('blake2s-256',
        'blake2s256').replace('blake2b-512', 'blake2b512'))
        .update(parts.join('\n')).digest('base64');
    }
    return { method: method, parts: parts, digest: digest,
             hash: world.grants.interactionHash(parts[0], parts[1], parts[2],
                                                parts[3], method) };
  });
  return { flows: flows, hashes: hashes,
           spends: await spends(at, tools.generator(9767)),
           types: TYPES, policy: POLICY };
}

// Operations counted one after another against one right's limits.
async function spends(at, random) {
  const Spend = at('gnap/gnap_spend').GnapSpend;
  const errorCodes = at('common/error_codes');
  let now = START;
  const spend = new Spend(Object.assign(Spend.defaultDeps(), {
    nowSec: function () {
      return now;
    } }));
  const iso = function (seconds) {
    return new Date(seconds * 1000).toISOString();
  };
  const LIMITS = [{ amount: 100, currency: 'EUR' }, { count: 3 },
    { amount: '10.50', currency: 'EUR', count: 5 },
    { count: 2, interval: 'R3/' + iso(START - 60) + '/PT2H' },
    { amount: 20, currency: 'USD', interval: 'R/' + iso(START) + '/P1D' },
    { count: 2, interval: iso(START + 600) + '/PT1H' },
    { window: { notBefore: iso(START + 30), notAfter: iso(START + 4000) },
      count: 4 },
    { window: { notAfter: iso(START + 100) }, amount: 5, currency: 'EUR' },
    { receivers: ['shop', 'bank'], count: 4 }, { receiver: 'shop' }, {},
    { count: 0 }, { amount: 0, currency: 'EUR' }];
  const AMOUNTS = [undefined, 1, 5, 10, '0.000001', '3.25', 0, -1, 'x', '1e3',
                   null, '10.50', 100, '99999999999999999999'];
  const out = [];
  for (let n = 0; n < 1500; n++) {
    now = START + random.pick([0, 0, 50]);
    const right = { type: random.pick(['pay', 'photo', undefined]),
                    identifier: random.pick([undefined, 'id-1']),
                    limits: copy(random.pick(LIMITS)) };
    const steps = [];
    let last = null;
    for (let k = 0; k < 7; k++) {
      if (last && random.chance(0.2)) {
        steps.push({ now: now, back: true, out: await spend.refund(last) });
        continue;
      }
      now += random.pick([0, 0, 10, 700, 8000]) *
        (random.chance(0.3) ? 1 : 0);
      const operation = { amount: random.pick(AMOUNTS),
        currency: random.pick(['EUR', 'EUR', 'USD', undefined]),
        receiver: random.pick(['shop', 'shop', 'bank', 'other', undefined,
                               7]) };
      const until = now + random.pick([-5, 60, 9000]);
      const got = await spend.spend({ grant: 'g' + n, right: right,
        operation: operation, expiresAt: until });
      last = got.ok ? got.spent : last;
      steps.push({ now: now, operation: copy(operation), until: until,
        out: got.ok ? { spent: Object.assign({}, got.spent, {
          amount: got.spent.amount.toString() }), totals: got.totals,
                        remaining: got.remaining, period: got.period }
          : { code: errorCodes.codeOf(got) || got.code, why: got.why,
              status: got.status, error: got.error } });
    }
    out.push({ grant: 'g' + n, right: copy(right), steps: copy(steps) });
  }
  return out;
}

module.exports = { build: build };
