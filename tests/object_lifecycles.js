// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/object_lifecycles.js
//
// ===========================================================================
// THE PAGE "OBJECT LIFECYCLES" SAYS WHAT THE CODE DOES (#3262).
//
// 1. Every state the code stores is a box of its object's diagram, and every
//    box that is not "Deleted" is one the code stores.
// 2. THE MOVES ARE OBSERVED. In a process with a directory of its own, an
//    object is put in every state of its diagram and every act of the diagram
//    is done to it there, by the function the console, the API or the protocol
//    calls. What moved must be the diagram's moves, drawn and undrawn, and
//    nothing else; and a new object is in a state the diagram starts in. An
//    agent's moves are read from `Agents.NEXT`, which its acts obey.
// 3. The page's table has a row for each move, the page names every state and
//    embeds every diagram with a text, and each object's own page links to it.
// 4. The committed diagrams are what the table draws.
//
// WHAT IS NOT HELD HERE, and has to be read when it changes:
//
//   * who may make a move, and what happens to sessions, tokens and
//     delegations: the tests of each feature hold those;
//   * the moves nobody asks for: the deletion of a registration nobody
//     verified, of a person who asked for it, of a federated client whose
//     registration ended, and the suspensions that follow from a sponsor or an
//     agent;
//   * an agent's dates, which change what is shown and store nothing;
//   * a service account, which is a person entry;
//   * a trust realm of this service as a subordinate, registered and revoked
//     with the realm;
//   * that the kinds under "Objects with no state of their own" have none.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'object_lifecycles',
  level: process.env.LOG_LEVEL || 'info' });
const agents = require('../common/agents');
const devices = require('../common/devices');
const kit = require('./agent_grant_kit.js');
const drawn = require('./tools/lifecycle_diagrams');

const ROOT = path.join(__dirname, '..');
const DOCS = path.join(ROOT, 'docs', 'v1.3.x');

// The object's own page, and the heading here it links to.
const LINKED = {
  'people.md': 'person',
  'self-registration.md': 'self-registration',
  'service-accounts.md': 'service-account',
  'applications.md': 'application',
  'agents.md': 'agent',
  'agent-delegation.md': 'agent-delegation',
  'devices.md': 'device',
  'oidfed.md': 'openid-federation-subordinate'
};

// The heading of the section that has a diagram's table.
const SECTIONS = {
  person: 'Person', registration: 'Self-registration',
  application: 'Application', agent: 'Agent',
  delegation: 'Agent delegation', platform: 'Agent platform',
  device: 'Device', subordinate: 'OpenID Federation subordinate'
};

// A state a reader is shown and no entry stores.
const SHOWN = ['superseded'];

function read(rel) {
  log.debug("Entering read().");
  log.debug("Leaving read().");
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

// A TypeScript module's source where the tree has it. The compiled file keeps
// the same literals.
function source(name) {
  log.debug("Entering source().");
  const ts = name + '.ts';
  log.debug("Leaving source().");
  return read(fs.existsSync(path.join(ROOT, ts)) ? ts : name + '.js');
}

// Every word the source stores in, or compares with, a `status`, and what is
// stored there that this cannot read. A status copied from another row is
// neither.
function statusWords(text) {
  log.debug("Entering statusWords().");
  const words = new Set();
  const unread = [];
  const code = text.replace(/^\s*(\/\/|\*|\/\*).*$/gm, '');
  const pattern = /\bstatus(?:\?)?(?: ===| !==|:| =)\s+([^;,{}\n)]+)/g;
  let hit = pattern.exec(code);
  while (hit) {
    const value = hit[1].trim();
    const literal = value.match(/'[a-z-]*'/g) || [];
    const named = /^[A-Za-z_]\w*$/.test(value)
      ? new RegExp('\\b(?:const|let) ' + value + '\\b[^=;]*= ([^;]+);')
        .exec(code) : null;
    const found = literal.length ? literal
      : named ? named[1].match(/'[a-z-]+'/g) || [] : [];
    found.filter((one) => one.length > 2)
      .forEach((one) => words.add(one.slice(1, -1)));
    if (!found.length && value !== 'string' && !/status/i.test(value)) {
      unread.push(value);
    }
    hit = pattern.exec(code);
  }
  log.debug("Leaving statusWords().");
  return { words: Array.from(words), unread: unread };
}

// The rows of one section's tables, or none and a failure that names it.
function rowsOf(t, page, heading) {
  log.debug("Entering rowsOf(). " + heading);
  const at = page.indexOf('\n## ' + heading + '\n');
  t.check(at >= 0, '3. the page has the section "' + heading + '"');
  const section = at < 0 ? '' : page.slice(at + 1).split('\n## ')[0];
  log.debug("Leaving rowsOf().");
  return section.split('\n').filter((line) => /^\| /.test(line))
    .map((line) => line.toLowerCase().split('|').slice(1, -1)
      .map((cell) => cell.trim()));
}

// Every move of a diagram, drawn or not, as `from act to`; "a or b" is two.
function movesOf(name) {
  log.debug("Entering movesOf(). " + name);
  const one = drawn.DIAGRAMS[name];
  const out = [];
  one.moves.concat(one.more || []).forEach(function (each) {
    each.label.split(' or ').forEach(function (act) {
      out.push({ from: each.from, act: act, to: each.to });
    });
  });
  log.debug("Leaving movesOf().");
  return out;
}

function same(t, got, wanted, what) {
  log.debug("Entering same().");
  const a = Array.from(got).sort().join(', ');
  const b = Array.from(wanted).sort().join(', ');
  t.check(a === b, what, 'the code: ' + b + '; drawn: ' + a);
  log.debug("Leaving same().");
}

// The boxes of a diagram that are states, not the end of the entry.
function states(name) {
  log.debug("Entering states().");
  log.debug("Leaving states().");
  return Object.keys(drawn.DIAGRAMS[name].boxes).filter(function (id) {
    return id !== 'deleted';
  });
}

function codeHasTheStates(t) {
  log.debug("Entering codeHasTheStates().");
  same(t, states('agent'), agents.Agents.STATES, '1. an agent\'s states');
  same(t, states('device'), devices.Devices.STATUSES,
       '1. a device\'s states');
  const stored = statusWords(source('common/agent_delegations'));
  same(t, states('delegation'),
       stored.words.filter((one) => SHOWN.indexOf(one) < 0),
       '1. a delegation\'s states');
  t.check(stored.unread.length === 0, '1. and every status stored there ' +
          'could be read', stored.unread.join(' | '));
  const list = /const REGISTRATION_STATUSES = \{([^}]*)\}/
    .exec(read('ldap/ldap_server.js'));
  t.check(!!list, '1. the directory lists a registration\'s states');
  same(t, states('registration'),
       (list ? list[1].match(/'[a-z-]+'/g) || [] : [])
         .map((one) => one.slice(1, -1)),
       '1. a registration\'s states');
  const platforms = /status: action === 'resume' \? '(\w+)' : '(\w+)'/
    .exec(source('common/agent_platforms'));
  t.check(!!platforms, '1. a platform is suspended and resumed in one place');
  same(t, states('platform'), platforms ? platforms.slice(1) : [],
       '1. a platform\'s states');
  log.debug("Leaving codeHasTheStates().");
}

function agentMoves(t) {
  log.debug("Entering agentMoves().");
  const NEXT = agents.Agents.NEXT;
  const ENDS = ['expired', 'revoked', 'terminated'];
  const acts = { releaseQuarantine: 'release' };
  const allowed = new Set();
  Object.keys(NEXT).forEach(function (from) {
    Object.keys(NEXT[from]).forEach(function (act) {
      if (from !== NEXT[from][act]) {
        allowed.add(from + ' ' + (acts[act] || act) + ' ' + NEXT[from][act]);
      }
    });
    if (ENDS.indexOf(from) >= 0) {
      t.check(Object.values(NEXT[from]).every((to) => ENDS.indexOf(to) >=
        ENDS.indexOf(from)), '2. nothing leads back from ' + from);
    }
  });
  // A resume returns to what the agent was, which the table of moves omits.
  allowed.add('suspended resume restricted');
  same(t, movesOf('agent').map((one) => one.from + ' ' + one.act + ' ' +
                               one.to), allowed, '2. an agent\'s moves');
  log.debug("Leaving agentMoves().");
}

// WHAT THE CODE DOES, OBSERVED. In a process with a directory of its own, an
// object is put in every state of its diagram and every act is done to it
// there; what each act made of the state is answered as `from act to`.
//
// A driver has `make`, the ways into each state, and `first`, the states one
// can be made in; `acts`, one function for each act; and `state`, which reads
// the state back from where it is stored.
function childMain() {
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const ldap = w.load('ldap/ldap_server');
      const applications = w.load('common/applications');
      let last = 0;
      const next = function (word) {
        last += 1;
        return 'olc-' + word + '-' + w.stamp + '-' + last;
      };

      // ---------------------------------------------------------------- people
      const credentials = w.load('common/credentials');
      const accounts = w.load('common/account_state');
      const person = function () {
        const name = next('person');
        ldap.createUser(name, { invent: false,
          attributes: { givenName: 'Olc', sn: 'Person' } });
        return name;
      };
      const PASSWORD = 'Correct-Horse-Battery-3262!';
      const withPassword = function () {
        const name = person();
        w.must(credentials.setPassword(name, PASSWORD), 'a password');
        return name;
      };
      const off = function (name) {
        w.must(accounts.setDisabled(name, true), 'disabled');
        return name;
      };
      const people = {
        first: ['waiting', 'enabled'],
        make: { waiting: [person], enabled: [withPassword],
                disabled: [() => off(person()), () => off(withPassword())] },
        acts: {
          activate: (id) => credentials.setPassword(id, PASSWORD),
          'remove the password': (id) => credentials.removePassword(id),
          disable: (id) => accounts.setDisabled(id, true),
          enable: (id) => accounts.setDisabled(id, false),
          delete: (id) => ldap.deletePerson(ldap.locateEntry(id).stored.dn)
        },
        state: function (id) {
          return !ldap.locateEntry(id).stored ? 'deleted'
            : credentials.accountDisabledState(id) === 'disabled' ? 'disabled'
              : credentials.hasPassword(id) ? 'enabled' : 'waiting';
        }
      };

      // --------------------------------------------------------- registrations
      const Api = w.load('mgmt-api/registration_api').RegistrationApi;
      const Jobs = w.load('common/registration_jobs').RegistrationJobs;
      const api = new Api(Api.defaultDeps());
      const jobs = new Jobs(Jobs.defaultDeps());
      const realms = w.load('common/realms');
      const attributes = function (id) {
        return ldap.locateEntry(id).stored.attributes;
      };
      const applied = function (status, facts) {
        return function () {
          const name = person();
          w.must(ldap.setRegistrationFacts(name, Object.assign(
            { status: status }, facts || {})), status);
          return name;
        };
      };
      const VERIFIED = { mailVerified: 'olc@example.test' };
      const APPROVED = { approvedAt: '20260101000000Z' };
      const registrations = {
        make: {
          pending: [applied('pending'), applied('pending', VERIFIED),
                    applied('pending', APPROVED)],
          'pending-verification': [applied('pending-verification')],
          'pending-approval': [applied('pending-approval')],
          inactive: [applied('inactive')], active: [applied('active')],
          rejected: [applied('rejected')]
        },
        acts: {
          approve: (id) => api.decide(id, 'approve'),
          reject: (id) => api.decide(id, 'reject'),
          verify: function (id) {
            const after = Object.assign({}, attributes(id),
              { stsmailverified: [VERIFIED.mailVerified] });
            return jobs.advanceMail({ username: id, before: {}, after: after,
                                      realm: realms.currentId() });
          }
        },
        state: (id) => String((attributes(id).stsregistrationstatus ||
                               [])[0])
      };
      // The first state, for every setting that decides it.
      const Policy = w.load('common/registration_policy');
      registrations.first = [];
      [true, false].forEach(function (mail) {
        [true, false].forEach(function (approval) {
          ['active', 'inactive'].forEach(function (otherwise) {
            registrations.first.push(Policy.initialStatus(
              { emailVerificationRequired: mail,
                administratorApprovalRequired: approval }, false, otherwise));
          });
        });
      });

      // ---------------------------------------------------------- applications
      const adminActions = w.load('admin-core/admin_actions');
      const SECRET = 'olc-first-secret';
      const register = function (id, secret) {
        return applications.register(id, { client_name: 'Olc',
          redirect_uris: ['https://' + id + '.example/cb'],
          token_endpoint_auth_method: 'client_secret_basic',
          client_secret: secret || 'olc-later-secret' });
      };
      const dynamic = function () {
        const id = next('client');
        note(!!register(id, SECRET), 'fixture: ' + id + ' is registered');
        return id;
      };
      const withdraw = (id) => adminActions.applicationsAction({
        action: 'revoke-registration', application: id }, {}, {});
      const withdrawn = async function () {
        const id = dynamic();
        w.must(await withdraw(id), id + ' is withdrawn');
        return id;
      };
      const registry = {
        first: ['seen', 'registered'],
        make: {
          seen: [function () {
            const id = next('seen');
            applications.seen({ identifier: id, kind: 'oauth2-client',
                                protocol: 'OAuth 2.0' });
            return id;
          }],
          registered: [dynamic],
          withdrawn: [withdrawn]
        },
        acts: {
          register: (id) => register(id),
          withdraw: withdraw,
          delete: (id) => applications.deleteApplication(id, {})
        },
        // A withdrawn registration leaves its addresses on the entry, and a
        // client that was only seen has registered none.
        state: function (id) {
          const app = applications.get(id);
          return !app ? 'deleted' : app.registered ? 'registered'
            : applications.clientConfigOf(id).redirect_uris.length
              ? 'withdrawn' : 'seen';
        }
      };

      // ------------------------------------------ delegations and platforms
      const granted = function () {
        return w.delegate(w.alice, w.agent(next('agent')));
      };
      const ended = function (act) {
        return function () {
          const id = granted();
          w.must(w.delegations[act](id, { actor: 'olc' }), act);
          return id;
        };
      };
      const delegations = {
        first: ['active'],
        make: { active: [granted], suspended: [ended('suspend')],
                revoked: [ended('revoke')] },
        acts: {
          suspend: (id) => w.delegations.suspend(id, { actor: 'olc' }),
          resume: (id) => w.delegations.resume(id, { actor: 'olc' }),
          revoke: (id) => w.delegations.revoke(id, { actor: 'olc' })
        },
        state: (id) => w.delegations.read(id).relationship.status
      };
      const host = w.agent('robot').host;
      const platform = function () {
        const issuer = w.outside.issuer('https://' + next('platform') +
                                        '.test');
        return w.register({ name: next('platform'), profile: 'wag',
          issuer: issuer.issuer, jwks: JSON.stringify(issuer.jwks),
          sponsor: 'alice-' + w.stamp, host: host }).id;
      };
      const platforms = {
        first: ['active'],
        make: { active: [platform], suspended: [function () {
          const id = platform();
          w.must(w.platforms.act('suspend', { id: id }, 'olc'), 'suspended');
          return id;
        }] },
        acts: {
          suspend: (id) => w.platforms.act('suspend', { id: id }, 'olc'),
          resume: (id) => w.platforms.act('resume', { id: id }, 'olc'),
          remove: (id) => w.platforms.act('remove', { id: id }, 'olc')
        },
        state: (id) => (w.platforms.get(id) || { status: 'deleted' }).status
      };

      // --------------------------------------------------------------- devices
      const register2 = w.load('common/devices');
      const device = () => w.must(register2.create({
        owner: 'alice-' + w.stamp, label: next('device') }, 'olc'),
      'a device').device.id;
      const devices = {
        first: ['active'],
        make: { active: [device], compromised: [function () {
          const id = device();
          w.must(register2.setStatus(id, 'compromised', 'olc'), 'compromised');
          return id;
        }] },
        acts: {
          'mark compromised': (id) => register2.setStatus(id, 'compromised',
                                                          'olc'),
          restore: (id) => register2.setStatus(id, 'active', 'olc'),
          remove: (id) => register2.remove(id, undefined, 'olc')
        },
        state: (id) => (register2.byId(id) || { status: 'deleted' }).status
      };

      // ----------------------------------------------------- what is switched
      const switched = function (first, make, set, remove, enabled) {
        return {
          first: first,
          make: { enabled: [() => make(true)], disabled: [() => make(false)] },
          acts: { enable: (id) => set(id, true),
                  disable: (id) => set(id, false), delete: remove },
          state: function (id) {
            const on = enabled(id);
            return on === null ? 'deleted' : on ? 'enabled' : 'disabled';
          }
        };
      };
      const made = async function (id, on, set) {
        w.must({ ok: (await set(id, on)) !== false }, id + ' is ' + on);
        return id;
      };
      const federation = w.federation;
      const setFederation = (id, on) => federation.update(id,
        { field: 'fedEnabled', value: on ? 'TRUE' : 'FALSE' });
      const relationship = function () {
        const id = next('fed');
        w.must(federation.create({ fedId: id, fedRole: 'service-provider',
          fedProtocol: 'oidc', fedPeer: 'https://' + id + '.test' }), id);
        w.must(federation.update(id, { field: 'fedTrustAnchor',
          value: 'https://anchor.olc.test' }), 'its anchor');
        return id;
      };
      const firstOf = function (id, driver) {
        return driver.state(id);
      };
      const relationships = switched([], (on) => made(relationship(), on,
        setFederation), setFederation, (id) => federation.remove(id),
      function (id) {
        const held = federation.get(id);
        return held ? String(held.fedEnabled) === 'TRUE' : null;
      });
      relationships.first = [firstOf(relationship(), relationships)];

      const store = w.load('xacml/xacml_store');
      const pap = w.load('xacml/xacml_admin');
      const policy = function (on) {
        const id = next('policy');
        w.must(store.write(id, store.SEED_DOCUMENT,
                           { isRoot: false, enabled: on }), id);
        return id;
      };
      const policies = switched(['enabled', 'disabled'], policy,
        (id, on) => pap.policyAction({ name: id,
                                       action: on ? 'enable' : 'disable' }),
        (id) => pap.policyAction({ name: id, action: 'delete' }),
        function (id) {
          const held = store.read(id);
          return held ? held.enabled !== false : null;
        });

      const peps = w.load('xacml/xacml_pep_registry');
      const pep = function () {
        const id = next('pep');
        peps.register({ name: id, identity: 'cn=' + id,
          certificateSubject: 'CN=' + id, thumbprint: id, authenticated: true,
          bias: 'deny', resource: 'https://' + id + '.test', hostname: id });
        return id;
      };
      const setPep = (id, on) => peps.setEnabled(id, on);
      const points = switched([], (on) => made(pep(), on, setPep), setPep,
        (id) => peps.remove(id), function (id) {
          const held = peps.read(id);
          return held ? held.enabled !== false : null;
        });
      points.first = [firstOf(pep(), points)];

      const trusts = w.load('kerberos/krb5_trusts');
      const trust = function () {
        const id = next('trust').toUpperCase() + '.TEST';
        w.must(trusts.add({ partnerRealm: id, incoming: { generate: true },
                            outgoing: null, attributes: [] }), id);
        return id;
      };
      const setTrust = (id, on) => trusts.setEnabled(id, on);
      const kerberos = switched([], (on) => made(trust(), on, setTrust),
        setTrust, (id) => trusts.remove(id), function (id) {
          const held = trusts.get(id);
          return held ? held.enabled !== false : null;
        });
      kerberos.first = [firstOf(trust(), kerberos)];

      const sources = w.load('attribute-sources/attribute_sources');
      let before = '';
      const source = async function () {
        // One source writes an attribute, so the one before gives way.
        if (before && sources.get(before)) {
          w.must(await sources.act({ action: 'remove-source', id: before },
                                   {}), before + ' is removed');
        }
        const id = next('source');
        before = id;
        w.must(await sources.act({ action: 'add-source', id: id,
          dialect: 'postgres', host: 'db.olc.test', database: 'hr',
          user: 'reader', table: 'people', keyColumn: 'login',
          columns: { room: 'roomNumber' }, onFailure: 'keep' }, {}), id);
        return id;
      };
      const setSource = (id, on) => sources.act({ action: 'update-source',
        id: id, enabled: on }, {});
      const databases = switched([], async (on) => made(await source(), on,
        setSource), setSource,
      (id) => sources.act({ action: 'remove-source', id: id }, {}),
      function (id) {
        const held = sources.get(id);
        return held ? held.enabled !== false : null;
      });
      databases.first = [firstOf(await source(), databases)];

      // ---------------------------------------------------------- subordinates
      const oidfed = w.load('oidfed/oidfed');
      const Events = w.load('oidfed/subordinate_events');
      const crypto = require('crypto');
      const jwk = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
        .publicKey.export({ format: 'jwk' });
      jwk.kid = w.load('common/crypto').jwkThumbprint(jwk);
      const req = { protocol: 'https', headers: { host: 'sts.test' },
                    query: {}, get: (name) => String(name).toLowerCase() ===
                      'host' ? 'sts.test' : '' };
      const federate = function (action) {
        return (id) => oidfed.act({ action: action + '-subordinate',
          entityId: id, jwks: JSON.stringify({ keys: [jwk] }) },
        { req: req });
      };
      const entity = (...actions) => async function () {
        const id = 'https://' + next('entity') + '.test';
        for (const action of ['add'].concat(actions)) {
          w.must(await federate(action)(id), id + ' ' + action);
        }
        return id;
      };
      const subordinates = {
        first: ['registered'],
        make: { registered: [entity()], suspended: [entity('suspend')],
                revoked: [entity('remove'), entity('suspend', 'remove')] },
        acts: { register: federate('add'), suspend: federate('suspend'),
                reinstate: federate('reinstate'),
                revoke: federate('remove') },
        state: function (id) {
          const held = oidfed.subordinates(req).filter((one) =>
            one.entityId === id)[0];
          const events = Events.history(id);
          return held ? (held.suspended ? 'suspended' : 'registered')
            : events.length && events[events.length - 1].event ===
              'revocation' ? 'revoked' : 'never';
        }
      };

      const drivers = { person: people, registration: registrations,
        application: registry, delegation: delegations, platform: platforms,
        device: devices, subordinate: subordinates,
        'switched: federation relationship': relationships,
        'switched: XACML policy': policies, 'switched: remote PEP': points,
        'switched: Kerberos trust': kerberos,
        'switched: attribute source': databases };
      for (const name of Object.keys(drivers)) {
        const driver = drivers[name];
        const moves = new Set();
        const wrong = [];
        for (const from of Object.keys(driver.make)) {
          for (const make of driver.make[from]) {
            for (const act of Object.keys(driver.acts)) {
              const id = await make();
              if (driver.state(id) !== from) {
                wrong.push(from + ' is ' + driver.state(id));
              }
              // A refused act answers so and moves nothing. None may throw.
              await driver.acts[act](id);
              const to = driver.state(id);
              if (to !== from) {
                moves.add(from + ' ' + act + ' ' + to);
              }
            }
          }
        }
        note(wrong.length === 0, 'fixture: ' + name + ' is put in each state',
             wrong.join(', '));
        note(true, 'OBSERVED ' + name, JSON.stringify({
          states: Object.keys(driver.make), moves: Array.from(moves),
          first: Array.from(new Set(driver.first)) }));
      }

      // What a new registration brings back, and what it does not.
      const again = await withdrawn();
      const raw = (id) => JSON.stringify(applications.get(id));
      note(raw(again).indexOf(SECRET) < 0 &&
           !applications.clientConfigOf(again).client_secret,
           '2. a withdrawn application has no secret');
      note(raw(again).indexOf('https://' + again + '.example/cb') >= 0,
           '2. and keeps its redirect URI');
      note(applications.createApplication({ identifier: again,
        protocols: ['oauth2'] }).ok === false,
      '2. nobody can create it again beside the entry');
      register(again);
      note(JSON.stringify(applications.clientConfigOf(again))
        .indexOf(SECRET) < 0 && applications.clientConfigOf(again)
        .client_secret === 'olc-later-secret',
      '2. registered again, it has the new secret and not the old one',
      JSON.stringify(applications.clientConfigOf(again)));

      // A revoked delegation gives way to a new one between the same two.
      const robot = w.agent('again');
      const old = w.delegate(w.alice, robot);
      w.must(w.delegations.revoke(old, { actor: 'olc' }), 'revoked');
      const fresh = w.delegate(w.alice, robot);
      note(fresh !== old && w.delegations.read(old).ok === false &&
           delegations.state(fresh) === 'active',
           '2. a new delegation takes the place of a revoked one');
    });
}

async function observedMoves(t) {
  log.debug("Entering observedMoves().");
  const seen = {};
  // Every finding is the test's own, but the observations, which are compared.
  await kit.child(childMain, 'object-lifecycles', 20)({
    log: t.log,
    check: function (ok, what, detail) {
      const hit = /^OBSERVED (.+)$/.exec(what);
      if (hit) {
        seen[hit[1]] = JSON.parse(detail);
        return true;
      }
      return t.check(ok, what, detail);
    }
  });
  const kinds = Object.keys(seen);
  same(t, new Set(kinds.map((one) => one.split(':')[0])),
       Object.keys(drawn.DIAGRAMS).filter((one) => one !== 'agent' &&
         one !== 'kept'), '2. every diagram with a state was observed');
  kinds.forEach(function (kind) {
    const name = kind.split(':')[0];
    const boxes = drawn.DIAGRAMS[name].boxes;
    same(t, states(name), seen[kind].states, '1. the states of ' + kind);
    same(t, movesOf(name).map((one) => one.from + ' ' + one.act + ' ' +
                              one.to), seen[kind].moves,
         '2. the moves of ' + kind);
    const starts = Object.keys(boxes).filter((id) => boxes[id].start);
    if (name === 'switched') {
      t.check(seen[kind].first.every((id) => starts.indexOf(id) >= 0),
              '2. the first state of ' + kind, seen[kind].first.join(', '));
    } else {
      same(t, starts, seen[kind].first, '2. the first states of ' + kind);
    }
  });
  log.debug("Leaving observedMoves().");
}

// Each move has a row: its state, its act and what the act makes of it.
function tablesHaveTheMoves(t, page) {
  log.debug("Entering tablesHaveTheMoves().");
  Object.keys(SECTIONS).forEach(function (name) {
    const boxes = drawn.DIAGRAMS[name].boxes;
    const rows = rowsOf(t, page, SECTIONS[name]);
    const has = function (cell, word) {
      return cell === 'any' || cell.split(/[^a-z-]+/).join(' ')
        .split(' or ').join(' ').concat(' ').indexOf(word + ' ') >= 0;
    };
    const missing = movesOf(name).filter(function (one) {
      return !rows.some((cells) => cells.length >= 3 &&
        has(cells[0], boxes[one.from].label.toLowerCase()) &&
        has(cells[1], one.act) &&
        has(cells[2], boxes[one.to].label.toLowerCase()));
    }).map((one) => one.from + ' ' + one.act + ' ' + one.to);
    t.check(missing.length === 0, '3. the page\'s table has every move of ' +
            name, missing.join('; '));
  });
  log.debug("Leaving tablesHaveTheMoves().");
}

function pageHasThem(t, page) {
  log.debug("Entering pageHasThem().");
  const text = page.toLowerCase();
  Object.keys(drawn.DIAGRAMS).forEach(function (name) {
    const one = drawn.DIAGRAMS[name];
    const found = new RegExp('!\\[([^\\]]{20,})\\]\\(lifecycles/' + name +
                             '\\.svg\\)').exec(page);
    t.check(!!found, '3. the page shows ' + name + ' with a text');
    const missing = Object.keys(one.boxes).map((id) => one.boxes[id].label)
      .concat(one.moves.map((each) => each.label.split(' or ')[0]))
      .filter((word) => name !== 'kept' &&
              text.indexOf(word.toLowerCase()) < 0);
    t.check(missing.length === 0, '3. the page names every state and act of ' +
            name, missing.join(', '));
  });
  Object.keys(LINKED).forEach(function (file) {
    t.check(read('docs/v1.3.x/' + file)
      .indexOf('(object-lifecycles.md#' + LINKED[file] + ')') >= 0,
    '3. ' + file + ' links to its lifecycle');
  });
  log.debug("Leaving pageHasThem().");
}

function committed(t) {
  log.debug("Entering committed().");
  const names = Object.keys(drawn.DIAGRAMS);
  names.forEach(function (name) {
    const file = path.join(drawn.OUT, name + '.svg');
    t.check(fs.existsSync(file) &&
            fs.readFileSync(file, 'utf8') === drawn.draw(name),
            '4. ' + name + '.svg is what the table draws',
            'run node tests/tools/lifecycle_diagrams.js --write');
  });
  same(t, fs.readdirSync(drawn.OUT), names.map((name) => name + '.svg'),
       '4. there is no other diagram');
  log.debug("Leaving committed().");
}

async function run(t) {
  log.debug("Entering run().");
  const page = fs.readFileSync(path.join(DOCS, 'object-lifecycles.md'),
                               'utf8');
  codeHasTheStates(t);
  agentMoves(t);
  await observedMoves(t);
  tablesHaveTheMoves(t, page);
  pageHasThem(t, page);
  committed(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'object_lifecycles',
  describe: 'the page about object lifecycles says what the code does (#3262)',
  run: run
};
