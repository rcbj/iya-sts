// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: consent.js
//
// ===========================================================================
// AN OVERRIDE IS NOT A RECORD, AND THE ONE THING THAT MUST NEVER HAPPEN IS FOR
// A PERSON TO BE ASKED ABOUT SOMETHING THEY HAVE ALREADY AGREED TO — OR NOT
// ASKED ABOUT SOMETHING THEY HAVE NOT.
//
// `common/consent.ts` decides both, out of two attributes that live in
// different containers and mean different things: `oauthConsent` on a PERSON is
// what they answered, and `oauthGlobalConsent` on an APPLICATION is an operator
// saying nobody should be asked. Every assertion below is about the boundary
// between them.
//
// ---------------------------------------------------------------------------
// WHY IN PROCESS, WHICH IS THE QUESTION tests/CLAUDE.md ASKS FIRST.
//
// Most of this feature belongs over HTTP and is not here. That the screen is
// drawn, that Allow issues a code and Deny returns `access_denied`, that
// `prompt=none` answers `consent_required`, that a global consent suppresses
// the prompt for a real sign-in — all of those are driven against the running
// service by `tests/protocol/sts_consent.js` and
// `tests/protocol/sts_admin_api_operations.js`. What is here is the three
// things that CANNOT be:
//
//   * **THE VALUE GRAMMAR.** `<when> <scope> <client_id>` is a string rule
//     whose whole justification is an edge case no request can produce on
//     demand: a client_id containing a SPACE or a `|`. The rule is that the
//     client_id is LAST and takes the remainder of the value, and the only way
//     to show that it holds is to write such a value and read it back. Asking
//     the service would be asking it to echo an answer this file can compute.
//
//   * **THE PRECEDENCE.** Which of three answers covers a scope — the person's
//     own, the application's override, or neither — is a pure function of two
//     attribute sets. Producing all six combinations over HTTP would mean six
//     sign-ins, six directory writes and a race against the clock in the
//     timestamp; here it is a stub and six assertions.
//
//   * **THE STATE ONLY AN `ldapmodify` CAN WRITE.** A value on somebody's entry
//     that is not in the shape this service writes. Both console doors and the
//     management API produce well-formed values by construction, so the only
//     way to reach it over HTTP would be to drive the LDAP socket in order to
//     create a state the API exists to prevent.
//
// The BOTH-WAYS case is the one worth reading first — a scope covered by the
// override AND by the person's own answer must report as the person's, because
// that is the fact that survives the override being taken away, and reporting
// it the other way round would make `revoke-global-consent` look like it had
// asked people who had already agreed.
// ===========================================================================

// Deleted rather than set, for the reason config_realm_layer.js gives: nothing
// here should depend on a developer's exported appconfig.
delete process.env.CONFIG_FILE;

const applications = require('../common/applications');
const consent = require('../common/consent');
const audit = require('../common/audit');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'consent',
  level: process.env.LOG_LEVEL || 'info' });

// ---------------------------------------------------------------------------
// THE TWO STUBS.
//
// `applications.setDirectory()` is the slot `ldap/ldap_server.js` fills at its
// own require time, and filling it here is what makes the registry answer
// without a directory, a socket or a realm — the same thing
// `user_graph_permissions.js` does and for the same reason.
//
// `consent.setDirectory()` is this feature's own slot. The stub is a plain
// object keyed by identity, so that a test can put a value on somebody's entry
// that the service would never write.
// ---------------------------------------------------------------------------
function entry(identifier, attributes) {
  log.debug("Entering entry().");
  const attrs = { appIdentifier: [identifier], cn: [identifier] };
  Object.keys(attributes || {}).forEach(function (name) {
    attrs[name] = attributes[name];
  });
  log.debug("Leaving entry().");
  return { dn: 'cn=' + identifier + ',ou=applications', origin: 'test',
           createdAt: '', modifiedAt: '', operational: [], attributes: attrs };
}

// `resource1` and `resource2` expose a permission of the SAME NAME under
// different bases. That is the pair the whole "record the WHOLE identifier"
// rule exists for: a consent stored as the bare `read` would cover both, and
// there is no way to notice from either one alone.
const REGISTRY = [
  entry('webapp1', {
    oauthClientId: ['webapp1'],
    oauthGlobalConsent: ['openid', 'https://resource1.example/read']
  }),
  entry('webapp2', { oauthClientId: ['webapp2'] }),
  entry('resource1', {
    oauthClientId: ['resource1'],
    oauthPermissionBaseUri: ['https://resource1.example/'],
    oauthPermission: ['read|Read resource1\'s data', 'write']
  }),
  entry('resource2', {
    oauthClientId: ['resource2'],
    oauthPermissionBaseUri: ['https://resource2.example/'],
    oauthPermission: ['read']
  })
];

function consentStore(seed) {
  log.debug("Entering consentStore().");
  const held = {};
  const withdrawn = {};
  Object.keys(seed || {}).forEach(function (key) {
    held[key] = (seed[key] || []).slice(0);
  });
  log.debug("Leaving consentStore().");
  return {
    values: held,
    hooks: {
      consentsOf: function (key) {
        log.debug("Entering consentsOf().");
        log.debug("Leaving consentsOf().");
        return { dn: 'uid=' + key + ',ou=users', found: !!held[key],
                 values: (held[key] || []).slice(0) };
      },
      addConsent: function (key, values) {
        log.debug("Entering addConsent().");
        held[key] = (held[key] || []).concat(values.filter(function (one) {
          return (held[key] || []).indexOf(one) < 0;
        }));
        log.debug("Leaving addConsent().");
        return { ok: true, dn: 'uid=' + key + ',ou=users' };
      },
      removeConsent: function (key, values) {
        log.debug("Entering removeConsent().");
        const before = (held[key] || []).length;
        held[key] = (held[key] || []).filter(function (one) {
          return values.indexOf(one) < 0;
        });
        log.debug("Leaving removeConsent().");
        return { ok: true, dn: 'uid=' + key + ',ou=users',
                 removed: before - held[key].length };
      },
      listConsents: function () {
        log.debug("Entering listConsents().");
        log.debug("Leaving listConsents().");
        return Object.keys(held).map(function (key) {
          return { dn: 'uid=' + key + ',ou=users', username: key,
                   values: held[key].slice(0) };
        });
      },
      // THE WITHDRAWALS (#172). The slot is validated whole, so a stub
      // without them is refused; they are a second map, since
      // `oauthConsentWithdrawn` is a second attribute.
      withdrawalsOf: function (key) {
        log.debug("Entering withdrawalsOf().");
        log.debug("Leaving withdrawalsOf().");
        return { values: (withdrawn[key] || []).slice(0) };
      },
      addWithdrawal: function (key, values) {
        log.debug("Entering addWithdrawal().");
        withdrawn[key] = (withdrawn[key] || []).concat(values);
        log.debug("Leaving addWithdrawal().");
        return { ok: true, dn: 'uid=' + key + ',ou=users' };
      },
      removeWithdrawal: function (key, values) {
        log.debug("Entering removeWithdrawal().");
        withdrawn[key] = (withdrawn[key] || []).filter(function (one) {
          return values.indexOf(one) < 0;
        });
        log.debug("Leaving removeWithdrawal().");
        return { ok: true, dn: 'uid=' + key + ',ou=users' };
      }
    }
  };
}

// Which scopes came back outstanding, as a plain sorted list, so an assertion
// reads as the sentence it is making.
function names(result) {
  log.debug("Entering names().");
  log.debug("Leaving names().");
  return result.names.slice(0).sort().join(' ');
}

function run(t) {
  log.debug("Entering run().");
  // WHAT WAS THERE BEFORE, PUT BACK AT THE END. `applications.js`'s directory
  // slot is ONE reference for the whole process and every later file in a run
  // reads through it, so a stub left installed answers every later question
  // about the registry with these four entries — which is the rule
  // `user_graph_permissions.js` states and this file did not follow.
  //
  // It went unnoticed because of the ORDER things happen to be required in:
  // `federation_map_bands.js` and `realm_directory_lookups.js` need a real
  // backing, and they were the first files to require `ldap/ldap_server.js`,
  // whose require-time `setDirectory()` repaired the damage on its way past.
  // The moment any earlier file required that module — which
  // `caep_initiating_entity.js` does, through `logout/logout.ts` — node's
  // module cache meant it was not required again, the repair never happened,
  // and two tests failed inside `applications.js` naming a function this stub
  // does not have. **A test that leaves process-wide state behind is a test
  // whose failure lands on somebody else's file.**
  const beforeDirectory = applications.directoryInstalled();
  // AND THE CONSENT REGISTER'S OWN SLOT, for the same reason (2026-09-18).
  // This file ends by installing a stub whose writes answer `noEntry` and
  // whose reads come back empty — and `setDirectory(null)` is REFUSED rather
  // than clearing it — so without this every later file in the run recorded
  // no consent and listed none, with no error anywhere.
  // `tests/consent_paging.js` was the file that noticed.
  const beforeConsentDirectory = consent.directoryInstalled();

  // `readApplication` as well as `allApplications`, because this feature reads
  // ONE entry by identifier — `applications.get(clientId)` — where
  // `user_graph_permissions.js` only ever walks the container. A stub short by
  // that member throws inside load() rather than answering "no such
  // application", which is a failure that names applications.js and has
  // nothing to do with it.
  applications.setDirectory({
    allApplications: function () {
      log.debug("Entering allApplications().");
      log.debug("Leaving allApplications().");
      return REGISTRY;
    },
    readApplication: function (identifier) {
      log.debug("Entering readApplication().");
      log.debug("Leaving readApplication().");
      return REGISTRY.filter(function (one) {
        return (one.attributes.appIdentifier || [])[0] === identifier;
      })[0] || null;
    }
  });

  // -----------------------------------------------------------------------
  t.log.info('the value grammar: the client_id is LAST because it is the one ' +
             'field with no rule');
  // -----------------------------------------------------------------------
  const when = new Date(Date.UTC(2026, 8, 1, 14, 30, 0));
  t.equal(consent.consentValueOf('openid', 'webapp1', when),
          '20260901143000Z openid webapp1',
          'a GeneralizedTime, the scope and the client, space-separated — ' +
          'the same spelling ldap_server.js writes every other timestamp in');

  const plain = consent.parseConsentValue('20260901143000Z openid webapp1');
  t.equal(plain.scope, 'openid', 'the scope reads back');
  t.equal(plain.client, 'webapp1', 'and so does the client');
  t.equal(plain.at, '20260901143000Z', 'and the instant it was agreed');

  const spaced = consent.parseConsentValue(
    consent.consentValueOf('https://resource1.example/read', 'a client with ' +
        'spaces', when));
  t.equal(spaced.client, 'a client with spaces',
          'A CLIENT_ID CONTAINING SPACES SURVIVES THE ROUND TRIP, which is ' +
          'the whole reason it is last: identifierProblem() refuses only a ' +
          'line break, a NUL and 512 characters, so a client_id may contain ' +
          'anything at all — and a grammar that split it on the last space ' +
          'would file that person\'s consent under a name nothing could ever ' +
          'revoke');
  t.equal(spaced.scope, 'https://resource1.example/read',
          'and the permission identifier is intact beside it');

  const barred = consent.parseConsentValue(
    consent.consentValueOf('write', 'weird|client', when));
  t.equal(barred.client, 'weird|client',
          'AND SO DOES ONE CONTAINING `|` — which is why the delimiter here ' +
          'is a space and not this repository\'s usual pipe: ' +
          '`oauthPermission`\'s `name|description` works because the ' +
          'unconstrained field is last there too, and here the unconstrained ' +
          'field contains pipes as happily as anything else');

  const junk = consent.parseConsentValue('something-somebody-typed');
  t.equal(junk.scope, '',
          'a value with no delimiters at all reads as NOT A CONSENT rather ' +
          'than as a consent to something — an ldapmodify can put anything ' +
          'in this attribute, and a parser that guessed would grant it');
  t.equal(consent.parseConsentValue('20260901143000Z openid').scope, '',
          'and so does one with only two fields: without a client_id it ' +
          'names no application, so there is nothing it could be a consent TO');
  t.equal(consent.parseConsentValue('this is not a consent').scope, '',
          'AND SO DOES A SENTENCE, which is the case that forced the ' +
          'timestamp to be CHECKED rather than merely split off: three words ' +
          'separated by spaces fit the grammar exactly, so a parser that ' +
          'only counted delimiters would read this as a consent to `is` for ' +
          'a client called `not a consent` — a permission granted to nobody, ' +
          'invented out of prose somebody left on an entry');

  // -----------------------------------------------------------------------
  t.log.info('a scope list is deduplicated and keeps its order');
  // -----------------------------------------------------------------------
  t.equal(consent.scopesOf('openid profile openid').join(' '), 'openid profile',
          'RFC 6749 section 3.3 says nothing about repetition, so `openid ' +
          'openid profile` is two scopes — and a screen that listed the same ' +
          'word twice would be asking one question twice');
  t.equal(consent.scopesOf('   ').length, 0,
          'and an empty scope parameter asks for nothing, so nothing is ' +
          'outstanding and no screen is drawn');

  // -----------------------------------------------------------------------
  t.log.info('THE PRECEDENCE: which of three answers covers a scope');
  // -----------------------------------------------------------------------
  // `alice` has agreed `profile` for webapp1 and nothing else. `webapp1`
  // carries a global consent for `openid` and for resource1's `read`.
  const store = consentStore({
    alice: [consent.consentValueOf('profile', 'webapp1', when)]
  });
  t.check(consent.setDirectory(store.hooks) === true,
          'the stub, WITH its three withdrawal hooks, is taken whole');

  const mixed = consent.outstanding({
    username: 'alice', clientId: 'webapp1',
    scope: 'openid profile email https://resource1.example/read'
  });
  t.equal(names(mixed), 'email',
          'ONLY `email` IS ASKED. `openid` is covered by the override, ' +
          '`profile` by what alice answered, and the delegated permission by ' +
          'the override again — three different reasons that all have to end ' +
          'in the same silence');

  const row = mixed.scopes.filter(function (one) {
    return one.scope === 'profile';
  })[0];
  t.check(row && row.consented === true && row.global === false,
          'the row for a scope alice agreed to says so, and does not claim ' +
          'an override she never had');
  const globalRow = mixed.scopes.filter(function (
      one) { return one.scope === 'openid'; })[0];
  t.check(globalRow && globalRow.global === true &&
          globalRow.consented === false,
          'and the row for the override says the opposite — the two are ' +
          'reported separately because removing them does different things');

  // BOTH AT ONCE. alice now also agrees `openid` personally, which the override
  // was already covering.
  store.hooks.addConsent('alice',
                         [consent.consentValueOf('openid', 'webapp1', when)]);
  const both = consent.outstanding({ username: 'alice', clientId: 'webapp1',
                                     scope: 'openid' });
  const bothRow = both.scopes[0];
  t.check(bothRow.consented === true && bothRow.global === true,
          'A SCOPE COVERED BOTH WAYS REPORTS BOTH, and the person\'s own ' +
          'answer is the one that survives the override being taken away — ' +
          'a register that reported only the override would make ' +
          'revoke-global-consent look as though it had started asking people ' +
          'who had already agreed');

  // -----------------------------------------------------------------------
  t.log.info('THE OVERRIDE IS KEYED ON (APPLICATION, SCOPE) AND NEVER ON THE ' +
             'SCOPE ALONE');
  // -----------------------------------------------------------------------
  const other = consent.outstanding({ username: 'alice', clientId: 'webapp2',
                                      scope: 'openid ' +
                                             'https://resource1.example/read' });
  t.equal(names(other), 'https://resource1.example/read openid',
          'BOTH ARE ASKED OF webapp2. webapp1 carries an override for ' +
          'exactly these two, and it consents them for webapp1 — an ' +
          'application registered afterwards that spells the same words is ' +
          'still asked, which is the whole reason the override is a pair ' +
          'rather than a service-wide list of harmless scopes');
  t.equal(names(consent.outstanding({ username: 'bob', clientId: 'webapp1',
                                      scope: 'openid profile' })),
          'profile',
          'AND IT COVERS EVERYBODY ON THE APPLICATION IT IS ON: bob has ' +
          'never signed in anywhere and is not asked about `openid` either');

  // -----------------------------------------------------------------------
  t.log.info('AN OVERRIDE ON A DELEGATED PERMISSION IS THE SAME OVERRIDE, ' +
             'and the identifier is what is matched');
  // -----------------------------------------------------------------------
  // The assertion this whole "store the WHOLE identifier" rule exists for.
  // resource1 and resource2 both expose `read`; webapp1's override names
  // resource1's.
  const twoReads = consent.outstanding({
    username: 'bob', clientId: 'webapp1',
    scope: 'https://resource1.example/read https://resource2.example/read'
  });
  t.equal(names(twoReads), 'https://resource2.example/read',
          'RESOURCE2\'S `read` IS STILL ASKED. Both permissions are called ' +
          '`read` and only one is consented, so a register that had stored ' +
          'the bare name would have silently consented an API nobody ' +
          'mentioned — and nothing downstream could ever have noticed, ' +
          'because the token it produces is a perfectly ordinary one');
  const permissionRow = twoReads.scopes.filter(function (one) {
    return one.scope === 'https://resource1.example/read';
  })[0];
  t.check(permissionRow && permissionRow.permission &&
          permissionRow.permission.identifier === 'resource1',
          'and the row resolves to the application that EXPOSES it, so the ' +
          'screen can say whose API is being asked for rather than printing ' +
          'a URL');
  t.equal(permissionRow.permission.description, 'Read resource1\'s data',
          'with the description somebody typed — a screen that listed five ' +
          'opaque words is a screen that teaches a person to press Allow');

  // -----------------------------------------------------------------------
  t.log.info('prompt=consent asks again and takes nothing away');
  // -----------------------------------------------------------------------
  const again = consent.outstanding({ username: 'alice', clientId: 'webapp1',
                                      scope: 'openid profile', all: true });
  t.equal(names(again), 'openid profile',
          'OIDC Core section 3.1.2.1: every requested scope is outstanding ' +
          'whatever is on the entry');
  t.equal(consent.consentsOf('alice').length, 2,
          'AND NOTHING WAS DELETED BY ASKING. Re-consenting adds nothing ' +
          'that is not already there and somebody who cancels keeps what ' +
          'they had — a prompt that cleared the entry first would make Deny ' +
          'destructive');

  // -----------------------------------------------------------------------
  t.log.info('a value only an ldapmodify can write is reported, never obeyed');
  // -----------------------------------------------------------------------
  store.values.carol = ['this is not a consent'];
  const register = consent.register();
  const odd = register.users.filter(function (one) {
    return one.username === 'carol';
  })[0];
  t.check(odd && odd.unreadable === true,
          'the register marks it unreadable and shows the raw value — a ' +
          'value the page silently dropped would be one somebody wrote on ' +
          'purpose and could not find out was being ignored');
  t.equal(names(consent.outstanding({ username: 'carol', clientId: 'webapp2',
                                      scope: 'profile' })),
          'profile',
          'AND IT CONSENTS NOTHING: carol is asked about `profile` exactly ' +
          'as though her entry were empty');
  t.equal(register.counts.unreadable, 1,
          'and the count says how many there are, so a directory somebody ' +
          'has been editing by hand says so on the page rather than in a log');

  // -----------------------------------------------------------------------
  t.log.info('the register keeps the two halves apart');
  // -----------------------------------------------------------------------
  const globals = register.globals.filter(function (
      one) { return one.client === 'webapp1'; });
  t.equal(globals.length, 2, 'both of webapp1\'s overrides are listed');
  const permissionGlobal = globals.filter(function (one) {
    return one.scope === 'https://resource1.example/read';
  })[0];
  t.equal(permissionGlobal.resource, 'resource1',
          'the one that names a permission says which application exposes it');
  t.equal(permissionGlobal.granted, false,
          'AND WHETHER THE CLIENT HOLDS THE GRANT, which is a different ' +
          'question and is answered separately: webapp1 has been consented ' +
          'this permission by an operator and never GRANTED it, so with ' +
          'oauth2.delegatedPermissionsEnforced on the request is refused ' +
          'anyway — consent and permission are two gates and this is the one ' +
          'place both are visible at once');
  const plainGlobal =
      globals.filter(function (one) { return one.scope === 'openid'; })[0];
  t.equal(plainGlobal.resource, '',
          'and an ordinary scope names no resource rather than being ' +
          'reported as a broken permission — most scopes are not permissions');

  // -----------------------------------------------------------------------
  t.log.info('with no directory installed, an answer is NOT remembered and ' +
             'NOT silently granted');
  // -----------------------------------------------------------------------
  consent.setDirectory(null);
  t.equal(consent.storable(), true,
          'a refused install leaves the previous one standing rather than ' +
          'half-replacing it — setDirectory() validates the object WHOLE, ' +
          'because a filler that installed the reads and neither write would ' +
          'draw the screen, record nothing, and draw it again');
  consent.setDirectory({ consentsOf: function () {
    log.debug("Entering consentsOf().");
    log.debug("Leaving consentsOf().");
    return { values: [] };
  },
                         addConsent: function () {
                           log.debug("Entering addConsent().");
                           log.debug("Leaving addConsent().");
                           return { ok: false, reason: 'noEntry' };
                         },
                         removeConsent: function () {
                           log.debug("Entering removeConsent().");
                           log.debug("Leaving removeConsent().");
                           return { ok: false };
                         },
                         listConsents: function () {
                           log.debug("Entering listConsents().");
                           log.debug("Leaving listConsents().");
                           return [];
                         },
                         withdrawalsOf: function () {
                           log.debug("Entering withdrawalsOf().");
                           log.debug("Leaving withdrawalsOf().");
                           return { values: [] };
                         },
                         addWithdrawal: function () {
                           log.debug("Entering addWithdrawal().");
                           log.debug("Leaving addWithdrawal().");
                           return { ok: false, reason: 'noEntry' };
                         },
                         removeWithdrawal: function () {
                           log.debug("Entering removeWithdrawal().");
                           log.debug("Leaving removeWithdrawal().");
                           return { ok: false };
                         } });
  const unstored = consent.record('dave', 'webapp2', ['profile']);
  t.equal(unstored.ok, true,
          'the authorization request is NOT failed — a mock that stopped ' +
          'issuing because it could not file the paperwork would be a mock ' +
          'that stopped answering');
  t.equal(unstored.stored, false,
          'AND IT SAYS IT WAS NOT WRITTEN DOWN, so the person is asked again ' +
          'next time. That is the honest consequence of ldap.autoCreateUsers ' +
          'being off, and it is the opposite of the tempting shortcut: an ' +
          'agreement that cannot be remembered is one nobody gave');
  t.equal(names(consent.outstanding({ username: 'dave', clientId: 'webapp2',
                                      scope: 'profile' })),
          'profile',
          'and the very next request asks again, which is what "not written ' +
          'down" has to mean if it means anything');
  // THE AUDIT ROW IS record()'s OWN (#2744): every caller gets one, not only
  // the consent screen. One the store could not keep (no entry) is still a
  // success, and its summary says so: `audit.js` has no `warning` outcome,
  // and keeps a string detail as the row's summary.
  const grantRow = audit.list().filter(function (event) {
    return event.action === 'consent.grant' && event.target === 'webapp2';
  })[0] || {};
  t.check(grantRow.actor === 'dave' && grantRow.outcome === 'success' &&
          /consented profile \(not written down: noEntry, so they will be asked again\)/.test(
            String(grantRow.summary)),
          'record() writes one consent.grant row, saying when nothing ' +
          'was stored, the person its actor when none is named',
          JSON.stringify(grantRow));
  consent.record('dave', 'gnap-client', ['digest-1'], 'an administrator',
                 { protocol: 'GNAP', names: ['the approved access'] });
  const viaRow = audit.list().filter(function (event) {
    return event.action === 'consent.grant' &&
           event.target === 'gnap-client';
  })[0] || {};
  t.check(viaRow.actor === 'an administrator' &&
          viaRow.protocol === 'GNAP' &&
          /consented the approved access/.test(String(viaRow.summary)),
          'and it carries the actor, the protocol and the names the caller ' +
          'passes', JSON.stringify(viaRow));

  // An Allow on authorization_details alone stores no scope and is still an
  // answer somebody gave (#2767); a call that names nothing is not one.
  const nothingStored = consent.record('dave', 'details-client', [], 'dave',
    { protocol: 'OAuth 2.0 / OIDC', channel: 'http',
      names: ['authorization_details:payment_initiation'] });
  consent.record('dave', 'empty-client', [], 'dave', {});
  const rowsFor = function (target) {
    return audit.list().filter(function (event) {
      return event.action === 'consent.grant' && event.target === target;
    });
  };
  const detailsRows = rowsFor('details-client');
  t.check(nothingStored.stored === false && detailsRows.length === 1 &&
          detailsRows[0].outcome === 'success' &&
          /consented authorization_details:payment_initiation$/.test(
            String(detailsRows[0].summary)),
          'an Allow on authorization_details alone writes its row, and does ' +
          'not say it was not written down', JSON.stringify(detailsRows));
  t.equal(rowsFor('empty-client').length, 0,
          'and an agreement to nothing writes none');

  // CLEAN UP THE PROCESS-WIDE STATE — see the top of this function. BOTH
  // SLOTS, each put back to WHAT WAS THERE. This comment used to say the
  // consent store was removed by the `setDirectory(null)` above; it was not —
  // that call is refused, which is the very thing it asserts — so the stub
  // installed after it stayed for the rest of the run.
  if (beforeConsentDirectory) {
    consent.setDirectory(beforeConsentDirectory);
  }
  t.check(consent.directoryInstalled() === beforeConsentDirectory ||
          !beforeConsentDirectory,
          'the consent register\'s slot is back to what this file found');
  applications.setDirectory(beforeDirectory);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'consent',
  describe:
    'an override is not a record, and neither is a value somebody typed',
  run: run
};
