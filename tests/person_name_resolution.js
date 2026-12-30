// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: person_name_resolution.js
//
// ===========================================================================
// A PERSON IS READ BY THE WHOLE NAME THE DIRECTORY HOLDS (#3215).
//
// `helpers.personKeyOf()` answers which person a name is, for every module
// that decides something about a person or reads or writes their entry;
// `helpers.principalNameOf()` reads a Kerberos principal, and
// `helpers.signInNameOf()` what somebody typed to sign in. Two people here,
// one named as the other's name plus a domain:
//
//   A. THE RESOLVERS: the whole name, the subject and the legacy subject; a
//      name nobody holds; a principal of this realm's own Kerberos realm and
//      of another; a typed name in each mode.
//   B. WHAT A PERSON HOLDS: groups, claims, consent, the account's state and
//      its credentials, each their own, both ways round.
//   C. SESSIONS AND SIGN-OUT: each ends their own, and the page of people
//      files each apart.
//   D. NAMES THAT ARRIVE: the authentication funnel, a federated subject, a
//      GNAP address.
//   E. AN ACCOUNT NAMED LIKE A PRINCIPAL of this realm's own Kerberos realm:
//      an administrator who names the principal reaches the person Kerberos
//      signs in, for a disable and for a sign-out, and the account itself is
//      reached by its subject, which its own pages send, its session and the
//      directory's own events.
//   G. CODE THAT ACTS HOLDS ONE ENTRY: the lock read and written by a disable,
//      an enable and every automatic path is that entry's own, while a door
//      refuses by either reading.
//   F. THE GUARD: `admin_stats.js`'s `identityOf()` and `identityKeyOf()`
//      split a name for a page and for counting. Only the FUNCTIONS listed
//      here ask them, and one that decides may not.
//
// `tests/protocol/sts_person_name_resolution.js` is the same over HTTP.
//
// WHY A CHILD PROCESS: it loads the whole protocol stack and replaces two
// mode predicates.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'person_name_resolution',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Who may ask the display helper: file, function, and what for. A function
// added here draws a page or counts; one that decides asks
// `helpers.personKeyOf()`. A row that nothing uses fails too.
const DISPLAY = {
  'common/admin_stats.js': {
    identityKeyOf: 'the key half of identityOf(), defined beside it'
  },
  'common/delegation.js': {
    party: 'the key of a party on a recorded act, which a page draws',
    nodeIdOf: 'the box a party is drawn in',
    applicationKeyOf: 'the box an application is drawn in',
    graph: 'the box an agent no act named is drawn in, inside its ' +
      'application, keyed as party() keys an act\'s agent (#3622)'
  },
  'common/user_graph.ts': {
    exactRow: 'the search box of the picture of one person',
    graphFor: 'the boxes of a credential\'s holder and its audience'
  },
  'common/credential_graph.ts': {
    graphOf: 'the boxes of the picture of one credential'
  },
  'admin-core/admin_views.ts': {
    delegationUserModel: 'the search box of the picture of one person',
    credentialLineageModel: 'which box is marked, and the link to a person'
  }
};

// The whole of what this file runs in the child, as source: no logger.
function childMain() {
  const ROOT = process.env.PNR_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const same = function (got, want, what) {
    note(JSON.stringify(got) === JSON.stringify(want), what,
         'expected ' + JSON.stringify(want) + ', got ' + JSON.stringify(got));
  };
  const q = function (name) {
    return require(ROOT + '/' + name);
  };
  (async function () {
    q('common/protocol_stack');
    const realms = q('common/realms');
    const ldap = q('ldap/ldap_server');
    const stats = q('common/admin_stats');
    const helpers = q('common/helpers');
    const mode = q('common/mode');
    const config = q('common/config');
    const consent = q('common/consent');
    const groupClaims = q('common/group_claims');
    const vcClaims = q('oid4vc/vc_claims');
    const accountState = q('common/account_state');
    const credentials = q('common/credentials');
    const authn = q('authn/authn');
    const logout = q('logout/logout');
    const federationMap = q('federation/federation_map');
    const gnapSubject = q('gnap/gnap_subject');

    const ONE = 'pnr-pat';
    const TWO = 'pnr-pat@two.example';
    const NOBODY = 'pnr-pat@nobody.example';
    const REALM = String(config.value('krb5.realm'));
    const OWN = ONE + '@' + REALM;
    const FOREIGN = ONE + '@PARTNER.EXAMPLE';
    const create = function (name, title) {
      return ldap.createUser(name, { invent: false,
        attributes: { cn: name, sn: 'Pnr', givenName: 'Pat', title: title,
                      mail: name.replace('@', '.') + '@mail.example' } });
    };
    const res = function () {
      return { set: function () {}, setHeader: function () {},
               append: function () {}, cookie: function () {},
               getHeader: function () {}, req: null };
    };
    const signIn = function (name) {
      return authn.startSession(res(), name, ['pwd'], '1', 'test', {});
    };
    const live = function (session) {
      return !!session && (authn.sessionsHeldUnder(session.user.username,
                                                   session.user.sub) || [])
        .some(function (one) {
          return one.id === session.id;
        });
    };

    await realms.run(realms.DEFAULT_REALM, async function () {
      create(ONE, 'one');
      create(TWO, 'two');
      const subOne = helpers.subjectForName(ONE);
      const subTwo = helpers.subjectForName(TWO);

      // === A. the resolvers =================================================
      note(/^urn:uuid:/.test(subOne) && /^urn:uuid:/.test(subTwo) &&
           subOne !== subTwo, 'A1. two people, two subjects',
           subOne + ' ' + subTwo);
      same([ONE, TWO, 'PNR-PAT@Two.Example', subTwo, 'urn:sts:user:' + TWO]
        .map(function (one) {
          return helpers.personKeyOf(one);
        }), [ONE, TWO, TWO, TWO, TWO],
           'A2. a name, another case of it, a subject and a legacy subject ' +
           'are the person holding the whole of it');
      same([helpers.personKeyOf(NOBODY), helpers.subjectForName(NOBODY)],
           [NOBODY, ''], 'A3. a name nobody holds is itself, and has no ' +
           'subject');
      same([helpers.personKeyOf(OWN), helpers.subjectForName(OWN),
            helpers.personKeyOf(OWN, { principal: true }),
            helpers.personKeyOf(FOREIGN, { principal: true }),
            helpers.personKeyOf(TWO, { principal: true })],
           [OWN, '', ONE, FOREIGN, TWO],
           'A4. a principal of this Kerberos realm is its person for a ' +
           'caller that takes principals, and one of another realm is not');
      same([helpers.principalNameOf(OWN), helpers.principalNameOf(FOREIGN),
            helpers.principalNameOf(ONE + '@' + REALM.toLowerCase()),
            helpers.principalNameOf('a@b.example@' + REALM)],
           [ONE, FOREIGN, ONE + '@' + REALM.toLowerCase(), 'a@b.example'],
           'A5. principalNameOf() takes off this realm\'s own realm only, ' +
           'compared exactly');
      same([TWO, NOBODY, ONE].map(function (one) {
        return helpers.signInNameOf(one);
      }), [TWO, ONE, ONE], 'A6. development: a typed name is the person ' +
           'holding it, and the part before the @ only where nobody does');
      const verifies = mode.verifiesCredentials;
      mode.verifiesCredentials = function () {
        return true;
      };
      same([TWO, NOBODY, OWN].map(function (one) {
        return helpers.signInNameOf(one);
      }), [TWO, NOBODY, OWN], 'A7. product: a typed name is as typed');
      mode.verifiesCredentials = verifies;

      // === B. what a person holds ===========================================
      ldap.createGroup('pnr-one', { members: [ONE] });
      ldap.createGroup('pnr-two', { members: [TWO] });
      const groups = function (name) {
        return (groupClaims.groupsOf(name).values || []).map(String)
          .filter(function (one) {
            return /pnr-/.test(one);
          });
      };
      const wantOne = groups(ONE);
      note(wantOne.length === 1 && /pnr-one/.test(wantOne[0]),
           'B1. the first is in their group', JSON.stringify(wantOne));
      note(groups(TWO).length === 1 && /pnr-two/.test(groups(TWO)[0]) &&
           groups(subTwo).join() === groups(TWO).join(),
           'B2. and the second in theirs, by name and by subject',
           JSON.stringify(groups(TWO)));
      same(groups(NOBODY), [], 'B3. a name nobody holds is in none');
      same([ONE, TWO].map(function (one) {
        return [].concat((vcClaims.entryAttributes(one) || {}).title)[0];
      }), ['one', 'two'], 'B4. claims come from the person\'s own entry');

      const asked = function (name) {
        return consent.outstanding({ username: name, clientId: 'pnr-app',
          client: { client_id: 'pnr-app' }, scope: 'openid',
          scopes: ['openid'] });
      };
      const held = function (name) {
        return ((ldap.existingUserEntry(name) || { attributes: {} })
          .attributes.oauthconsent || []).length;
      };
      const before = JSON.stringify(asked(ONE));
      consent.record(TWO, 'pnr-app', ['openid']);
      same([held(ONE), held(TWO)], [0, 1],
           'B5. a consent is written on the entry of the one who gave it');
      same(JSON.stringify(asked(ONE)), before,
           'B6. and the other is still asked');
      note(consent.consentsOf(TWO).length === 1 &&
           consent.consentsOf(ONE).length === 0,
           'B7. each reads their own', JSON.stringify(consent.consentsOf(ONE)));
      consent.record(ONE, 'pnr-other', ['openid']);
      same([held(ONE), held(TWO)], [1, 1], 'B8. and the other way round');

      await credentials.setPassword(ONE, 'Pnr-First.Horse.42!');
      await credentials.setPassword(TWO, 'Pnr-Second.Horse.43!');
      mode.verifiesCredentials = function () {
        return true;
      };
      const verdicts = [];
      for (const pair of [[ONE, 'Pnr-First.Horse.42!'],
                          [TWO, 'Pnr-Second.Horse.43!'],
                          [TWO, 'Pnr-First.Horse.42!'],
                          [ONE, 'Pnr-Second.Horse.43!'],
                          [NOBODY, 'Pnr-First.Horse.42!']]) {
        verdicts.push(!!(await credentials.verifyAsync(pair[0], pair[1],
                                                       {})).ok);
      }
      mode.verifiesCredentials = verifies;
      same(verdicts, [true, true, false, false, false],
           'B9. each password opens its own account and no other');
      credentials.beginTotpEnrolment(ONE);
      const codes = credentials.beginBackupCodes(ONE);
      if (codes && codes.handle) {
        credentials.confirmBackupCodes(ONE, codes.handle);
      }
      const first = String(((codes && codes.codes) || [])[0] || '');
      note(first && !credentials.verifyBackupCode(TWO, first).ok &&
           !credentials.verifyBackupCode(NOBODY, first).ok &&
           credentials.verifyBackupCode(ONE, first).ok,
           'B10. a recovery code is spent by its own holder only',
           first ? 'a code was made' : JSON.stringify(codes));

      // === C. sessions and sign-out =========================================
      let s1 = signIn(ONE);
      let s2 = signIn(TWO);
      same([s1.user.username, s1.user.sub, s2.user.username, s2.user.sub],
           [ONE, subOne, TWO, subTwo], 'C1. each session is its person\'s');
      const rows = stats.userRows().map(function (row) {
        return row.key;
      });
      note(rows.indexOf(ONE) >= 0 && rows.indexOf(TWO) >= 0,
           'C2. the page of people files each apart',
           JSON.stringify(rows.filter(function (one) {
             return /^pnr-/.test(one);
           })));
      logout.terminate(helpers.personKeyOf(TWO), [],
                       { by: 'a test', channel: 'internal' });
      same([live(s1), live(s2)], [true, false],
           'C3. signing the second out ends theirs only');
      s2 = signIn(TWO);
      accountState.endEverything(ONE, {});
      same([live(s1), live(s2)], [false, true],
           'C4. and the first\'s everything is only theirs');
      s1 = signIn(ONE);
      accountState.endEverything(TWO, {});
      same([live(s1), live(s2)], [true, false], 'C5. both ways round');
      accountState.endEverything(OWN, {});
      same(live(s1), true, 'C6. ending what a name nobody has holds ends ' +
           'nobody\'s sessions');
      credentials.setAccountDisabled(ONE, true, { reason: 'a test' });
      const state = [ONE, TWO].map(function (one) {
        return accountState.disabledState(one) === 'disabled';
      });
      same(state, [true, false], 'C7. disabling the first says nothing of ' +
           'the second');
      note(!signIn(ONE) && live(signIn(TWO)),
           'C8. and only the first starts no session');
      credentials.setAccountDisabled(ONE, false, {});
      const autocreate = config.value('ldap.autocreateUsers');
      config.setOverride('ldap.autocreateUsers', 'false');
      same([NOBODY, FOREIGN].map(function (one) {
        return !!signIn(one);
      }), [false, false], 'C9. a name nobody holds starts no session where ' +
           'this realm creates nobody');
      config.setOverride('ldap.autocreateUsers', String(autocreate));

      // === D. names that arrive =============================================
      const funnel = function (presented, protocol) {
        stats.recordAuthentication({ presented: presented,
                                     protocol: protocol, method: 'a test' });
        return !!ldap.existingUserEntry(presented);
      };
      same([funnel(OWN, 'Kerberos v5'), funnel(FOREIGN, 'Kerberos v5')],
           [false, true], 'D1. a Kerberos principal of this realm is its ' +
           'person, and one of another realm is a person of its own');
      note(helpers.subjectForName(FOREIGN) !== subOne,
           'D2. with a subject of their own', helpers.subjectForName(FOREIGN));
      const Map = federationMap.FederationMap;
      same([Map.lookupName(NOBODY), Map.lookupName('did:web:a@b'),
            Map.lookupName('emailAddress=a@b,O=c')],
           [ONE, 'did:web:a@b', 'emailAddress=a@b,O=c'],
           'D3. a partner\'s value nobody here holds is looked up before ' +
           'its last @, a DN and a DID whole');
      const mapped = function (value) {
        return federationMap.usernameFor(
          { fedId: 'pnr-rel' }, { sub: value }, value);
      };
      let answered = [];
      try {
        answered = [TWO, NOBODY].map(function (one) {
          const got = mapped(one);
          return String((got && got.username) || got || '');
        });
      } catch (e) {
        answered = ['threw ' + e.message];
      }
      same(answered, [TWO, ONE], 'D4. and whole where an entry here holds it');
      const address = gnapSubject.GnapSubject.nameInAddress;
      same([address(TWO), address(NOBODY),
            address('pnr-pat@mail.example'),
            address(ONE + '@sts.example', 'https://sts.example/gnap')],
           [TWO, NOBODY, ONE, ONE],
           'D5. a GNAP address is the person called that, the one holding ' +
           'the mailbox, or a name at this issuer; otherwise nobody');

      // === E. an account named like a principal =============================
      // From while the realm had no KDC: with one, the name is refused beside
      // the person it is the principal of (#3349, kerberos_address_names.js).
      config.setOverride('krb5.enabled', 'false');
      create(OWN, 'own');
      config.clearOverride('krb5.enabled');
      const subOwn = helpers.subjectForName(OWN);
      const principal = { principal: true };
      note(/^urn:uuid:/.test(subOwn) && subOwn !== subOne,
           'E1. an account may be named like a principal of this Kerberos ' +
           'realm', subOwn);
      same([helpers.personKeyOf(OWN), helpers.personKeyOf(subOwn, principal),
            helpers.personKeyOf(OWN, principal),
            helpers.personKeyOf(TWO, principal)], [OWN, OWN, ONE, TWO],
           'E2. a name and a subject are that account, and a principal is ' +
           'the person Kerberos signs in');
      const filed = stats.recordAuthentication({ presented: OWN,
        protocol: 'Kerberos v5', method: 'a test' });
      same(filed && filed.key, ONE, 'E3. as the authentication funnel ' +
           'files it');
      const actions = q('admin-core/admin_actions');
      const by = { actor: 'a test', via: 'api' };
      const locks = function () {
        return [ONE, OWN].map(function (one) {
          return credentials.accountDisabledState(one) === 'disabled';
        });
      };
      let own = signIn(OWN);
      s1 = signIn(ONE);
      same([own.user.sub, s1.user.sub], [subOwn, subOne],
           'E4. each signs in as themselves');
      // The page of the account called that, drawn as the console draws it,
      // and what its forms and its link name.
      const drawn = String((await q('tests/tools/console_page.js')
        .consolePage(ROOT).draw('/admin/users', { user: OWN })).html);
      const posted = function (action) {
        const found = new RegExp('name="action" value="' + action +
          '"><input type="hidden" name="user" value="([^"]*)"')
          .exec(drawn);
        return found ? found[1] : 'no form';
      };
      const linked = /\/admin\/logout\?user=([^"&]*)/.exec(drawn);
      same([posted('global'), posted('disable'),
            decodeURIComponent(linked ? linked[1] : 'no link')],
           [subOwn, subOwn, subOwn], 'E5. the page of an account names it by ' +
           'its subject to sign it out and to disable it');
      actions.logoutAction({ action: 'global', user: posted('global') }, by);
      same([live(s1), live(own)], [true, false], 'E5a. and its Sign out ends ' +
           'that account\'s sessions and nobody else\'s');
      own = signIn(OWN);
      actions.logoutAction({ action: 'global', user: OWN }, by);
      same([live(s1), live(own)], [false, true], 'E5b. the principal, typed ' +
           'by an administrator, is the person Kerberos signs in');
      s1 = signIn(ONE);
      const off = actions.usersAction({ action: 'disable', user: OWN }, by);
      same([off.ok, off.username, locks(), live(s1), live(own)],
           [true, ONE, [true, false], false, true],
           'E6. and a disable by it locks and signs out the same one');
      note(accountState.isDisabled(OWN), 'E7. a door handed the principal ' +
           'refuses it');
      actions.usersAction({ action: 'enable', user: OWN }, by);
      s1 = signIn(ONE);
      const offOwn = actions.usersAction({ action: 'disable', user: subOwn },
                                         by);
      same([offOwn.ok, offOwn.username, locks(), live(s1), live(own)],
           [true, OWN, [false, true], true, false],
           'E8. by its subject, the account itself, and nobody else');
      actions.usersAction({ action: 'enable', user: subOwn }, by);
      own = signIn(OWN);
      accountState.endEverything(OWN, {});
      same([live(s1), live(own)], [true, false],
           'E9. what names an entry ends that entry\'s sessions');
      own = signIn(OWN);
      const door = new logout.Logout(Object.assign(
        logout.Logout.defaultDeps(), {
          authn: Object.assign({}, authn, {
            multipleAccounts: function () {
              return false;
            },
            sessionOf: function () {
              return own;
            }
          }),
          mode: Object.assign({}, mode, {
            opensTestControls: function () {
              return false;
            }
          })
        }));
      const askedFor = [OWN, ONE].map(function (one) {
        const got = door.subjectOf({ query: {} }, { username: one });
        return got.refused ? 'refused' : got.key;
      });
      same(askedFor, [OWN, 'refused'], 'E10. at the sign-out page an ' +
           'account may name itself, and not that person');
      const adminApi = q('mgmt-api/admin_api');
      const owned = new adminApi.AdminApi(adminApi.AdminApi.defaultDeps());
      const target = function (action, name) {
        const got = owned.ownedOperationOf({ method: 'POST',
          path: '/admin-api/users/' + action, query: {},
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ user: name }) });
        return got && got.id;
      };
      same([target('disable', OWN), target('enable', OWN),
            target('disable', subOwn), target('rotate-password', OWN)],
           [ONE, ONE, OWN, OWN], 'E11. and an owner\'s rule is asked about ' +
           'the account the act is on');
      // Where naming somebody is open, the page's own forms and its link come
      // back as the account the page was drawn for.
      const open = new logout.Logout(Object.assign(
        logout.Logout.defaultDeps(), {
          authn: Object.assign({}, authn, {
            multipleAccounts: function () {
              return false;
            },
            sessionOf: function () {
              return own;
            }
          })
        }));
      own = signIn(OWN);
      const request = { query: {}, headers: {}, get: function () {} };
      const view = open.signOutView(request).json.view || {};
      const back = open.subjectOf(request, { username: view.username });
      same([view.username, back.key], [subOwn, OWN], 'E12. the sign-out ' +
           'page\'s own form names the account it was drawn for');
      const left = open.resultView({ key: OWN, scope: 'selected' },
                                   { total: 1 });
      const none = open.resultView({ key: OWN, scope: 'global' },
                                   { total: 0 });
      same([left.key, none.key, open.subjectOf(request, { username: OWN }).key],
           [subOwn, OWN, ONE], 'E13. and so does the link to what is left; a ' +
           'principal somebody types is still the person it signs in');

      // === G. code that acts holds one entry ================================
      // ONE is disabled and OWN is not, or the other way round: each path
      // reads and writes the lock of the account it was given.
      const lock = function (one, other) {
        credentials.setAccountDisabled(ONE, one, {});
        credentials.setAccountDisabled(OWN, other, {});
      };
      lock(true, false);
      same([accountState.disabledState(OWN), accountState.disabledState(subOwn),
            accountState.disabledState(ONE), accountState.isDisabled(OWN),
            accountState.isDisabled(subOwn)],
           ['enabled', 'enabled', 'disabled', true, false],
           'G1. one entry\'s own lock; a door that cannot tell which is ' +
           'meant refuses either');
      const direct = accountState.setDisabled(OWN, true, by);
      same([direct.ok, direct.changed, locks()], [true, true, [true, true]],
           'G2. a disable while the other is disabled locks the account');
      lock(false, true);
      const enabled = accountState.setDisabled(OWN, false, by);
      same([enabled.ok, enabled.changed, locks()], [true, true,
           [false, false]], 'G3. and an enable enables it');

      lock(true, false);
      const signals = q('ssf/ssf_transmitters').SsfTransmitters;
      const reacted = await new signals(signals.defaultDeps()).react(
        { fedId: 'pnr-rel' }, 'disable', 'account-disabled', OWN,
        { DISABLE_ACCOUNT: 'disable' }, {});
      same([reacted.done, locks()], [true, [true, true]],
           'G4. a partner\'s signal disables the account it is about');

      lock(true, false);
      const risk = q('risk/risk_engine').RiskEngine;
      await new risk(risk.defaultDeps()).take('risk-disable',
        { username: OWN, subject: subOwn, level: 'high', score: 90,
          signals: [] });
      same(locks(), [true, true], 'G5. and so does a risk response');

      lock(true, false);
      const federation = q('federation/federation');
      const kept = {};
      const stubs = {
        inRole: function () {
          return [{ fedId: 'pnr-rel' }];
        },
        signsIn: function () {
          return true;
        },
        provisionIdleMinutesOf: function () {
          return 1;
        },
        idleCandidates: function () {
          return [{ username: OWN, lastSeen: '20200101000000Z' }];
        }
      };
      Object.keys(stubs).forEach(function (one) {
        kept[one] = federation[one];
        federation[one] = stubs[one];
      });
      const swept = q('federation/federation_provision').sweepIdle();
      Object.assign(federation, kept);
      same([swept.disabled, locks()], [1, [true, true]],
           'G6. and so does the idle sweep of a relationship');

      // Self-registration is not on every release line.
      const there = function (name) {
        return ['.ts', '.js'].some(function (one) {
          return require('fs').existsSync(ROOT + '/' + name + one);
        });
      };
      if (there('portal/portal_registration')) {
        lock(true, false);
        const Portal = q('portal/portal_registration').PortalRegistration;
        const portal = new Portal(Object.assign(Portal.defaultDeps(), {
          directory: function () {
            return { setRegistrationFacts: function () {
              return { ok: true };
            }, securityRosterClosingRefusal: function () {
              // Not a holder of the Security Administrator role (#3345).
              return null;
            } };
          }
        }));
        portal.open = function () {
          return true;
        };
        portal.say = function () {
          return '';
        };
        let told = null;
        portal.requestDeletion({
          json: function (r, status) {
            told = status;
          },
          refuse: function (r, status) {
            told = status;
          }
        }, {}, { username: OWN, sub: subOwn }, { confirm: true });
        same([told, locks()], [200, [true, true]],
             'G7. and so does a person\'s own request to be deleted');
      }
      if (there('common/registration_jobs')) {
        lock(true, false);
        const jobs = q('common/registration_jobs');
        const job = new jobs.RegistrationJobs(
          jobs.RegistrationJobs.defaultDeps());
        const due = function () {
          const entry = ldap.existingUserEntry(OWN);
          return job.stillDue(ldap, Object.assign({}, entry, {
            attributes: Object.assign({}, entry.attributes, {
              stsdeletionrequestedat: ['20200101000000Z'] }) }),
            jobs.DELETE_JOB);
        };
        const whileOther = due();
        lock(false, true);
        same([whileOther.yes, due().yes], [false, true],
             'G8. the clean-up deletes an account on its own lock and on ' +
             'nobody else\'s');
      }

      // What a deleted account held, after its entry is gone.
      lock(false, false);
      s1 = signIn(ONE);
      own = signIn(OWN);
      const gone = ldap.deletePerson(ldap.existingUserEntry(OWN).dn);
      accountState.endEverything(OWN, {});
      same([gone.ok, helpers.subjectForName(OWN), live(s1), live(own)],
           [true, '', true, false], 'G9. ending what a deleted ' +
           'account held ends nobody else\'s sessions');
    });
  })().then(function () {
    require('fs').writeFileSync(process.env.PNR_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  }, function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
    require('fs').writeFileSync(process.env.PNR_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pnr-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env);
  Object.keys(env).forEach(function (name) {
    if (/^STS_/.test(name) || name === 'CONFIG_FILE') {
      delete env[name];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(env, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                PNR_ROOT: ROOT, PNR_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // Reported by the check below, with what the child printed.
    findings = null;
  }
  fs.rmSync(dir, { recursive: true, force: true });
  t.check(!!findings, 'the child reported',
          String(result.stderr || result.error || '').slice(0, 800));
  log.debug("Leaving inAChild().");
  return findings || [];
}

// Every source file of the service, a compiled `x.js` beside its `x.ts` left
// out: the source is what is read.
function sources(dir, out) {
  log.debug("Entering sources(). " + dir);
  const skipped = ['node_modules', 'node-ldapjs', 'tests', 'rust', 'sdk',
                   'companion', 'docs', 'deploy', 'debugger', 'types',
                   'xacml-pep', 'models', 'apidocs', 'coverage'];
  fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })
    .forEach(function (one) {
      const name = path.posix.join(dir, one.name);
      if (one.isDirectory()) {
        if (one.name.charAt(0) !== '.' && skipped.indexOf(one.name) < 0) {
          sources(name, out);
        }
      } else if (/\.(js|ts)$/.test(one.name) &&
                 !(/\.js$/.test(one.name) && fs.existsSync(
                   path.join(ROOT, name.replace(/\.js$/, '.ts'))))) {
        out.push(name);
      }
    });
  log.debug("Leaving sources().");
  return out;
}

// The words that open a block and are no function's name.
const BLOCKS = ['if', 'for', 'while', 'switch', 'catch', 'return', 'function'];

// The named function around a line: the nearest line above it, further left
// each time, that begins one. A callback belongs to the function it is
// written in, and code outside every function is `(module)`. One that this
// cannot name is in nobody's list, so the guard fails rather than passes.
function functionAround(lines, at) {
  log.debug("Entering functionAround().");
  let indent = lines[at].search(/\S/);
  for (let i = at - 1; i >= 0 && indent > 0; i--) {
    const depth = lines[i].search(/\S/);
    if (depth < 0 || depth >= indent) {
      continue;
    }
    indent = depth;
    const head = lines[i].trim();
    const found =
      /^(?:async\s+)?function\s*\*?\s*([\w$]+)/.exec(head) ||
      /^(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s+)?(?:function\b|\()/
        .exec(head) ||
      (/^[^(]*\(.*(?:\bfunction\b|=>)/.test(head) ? null
        : new RegExp('^(?:(?:private|protected|public|static|async|' +
                     'readonly)\\s+)*([\\w$]+)\\s*(?:<[^(]*>)?\\(').exec(head));
    if (found && BLOCKS.indexOf(found[1]) < 0) {
      log.debug("Leaving functionAround().");
      return found[1];
    }
  }
  log.debug("Leaving functionAround(). None.");
  return '(module)';
}

// A name given to the register itself: by assignment, by an `import x =
// require()`, or taken out of the dependencies as `{ stats: x }`.
const ALIAS = new RegExp('(?:(?:const|let|var|import)\\s+([\\w$]+)\\s*' +
  '(?::[^=;\\n]*)?=\\s*(?:[\\w$.]*stats\\w*(?:\\(\\))?|' +
  'require\\([\'"][^\'"]*admin_stats[\'"]\\))\\s*;|' +
  '\\bstats\\s*:\\s*([\\w$]+)\\s*[,}])', 'gi');

// Where a source asks the display helper: any `identityKeyOf`, however it is
// reached, and an `identityOf` of the register (`stats`, `adminStats`,
// `require('…/admin_stats')`), taken out of it by name included. Other
// modules have an `identityOf()` of their own, which is not this one. In the
// register itself a bare call is the display helper's.
function usesOf(source, own) {
  log.debug("Entering usesOf().");
  const lines = source.split('\n').map(function (line) {
    return /^\s*(\/\/|\*|\/\*)/.test(line) ||
      /^\s*log\.debug\("(Entering|Leaving) /.test(line) ? '' : line;
  });
  // A type names a member of the register without asking it.
  const code = lines.join('\n').replace(/Pick<typeof stats,[^>]*>/g,
    function (text) {
      return text.replace(/[^\n]/g, ' ');
    });
  const patterns = own
    ? [/(?<!function )\bidentity(?:Key)?Of\s*\(/g]
    : [/\bidentityKeyOf\b/g,
       // The register under another name: `const s = this.deps.stats;`.
       ...Array.from(code.matchAll(ALIAS)).filter(function (match) {
         return !/stats/i.test(match[1] || match[2]);
       }).map(function (match) {
         return new RegExp('(?<![\\w$.])' +
           (match[1] || match[2]).replace(/\$/g, '\\$') +
           '\\s*(?:\\?\\.|\\.)\\s*identityOf\\b', 'g');
       }),
       /stats\w*(?:['"]\))?(?:\(\))?\s*(?:\?\.|\.)\s*identityOf\b/gi,
       /stats\w*(?:['"]\))?(?:\(\))?\s*(?:\?\.)?\[\s*['"]identityOf\b/gi,
       /\bidentityOf\b[^{}=;()]*\}\s*=[^;]*stats/gi];
  const out = [];
  patterns.forEach(function (pattern) {
    Array.from(code.matchAll(pattern)).forEach(function (match) {
      const at = code.slice(0, match.index + match[0].search(/\S/))
        .split('\n').length - 1;
      out.push(functionAround(lines, at));
    });
  });
  log.debug("Leaving usesOf(). " + out.length);
  return out;
}

function guard(t) {
  log.debug("Entering guard().");
  // The guard's own reading, on sources written here.
  const planted = function (body) {
    return usesOf('class A {\n  decides(who) {\n    ' + body + '\n  }\n}\n',
                  false).join();
  };
  const seen = ['return stats.identityKeyOf(who);',
                'return adminStats.identityOf(who).key;',
                'return this.deps.stats().identityOf(who).key;',
                'return list.map(function (one) {\n' +
                  '      return this.register.identityKeyOf(one);\n    });',
                'return require(\'../common/admin_stats\')\n' +
                  '      .identityOf(who).key;',
                'const { identityOf } = this.deps.stats;',
                'const register = this.deps.stats;\n' +
                  '    return register.identityOf(who).key;',
                'const { log, stats: known } = this.deps;\n' +
                  '    return known.identityOf(who).key;',
                'const r = require(\'../common/admin_stats\');\n' +
                  '    return r.identityOf(who).key;'].map(planted);
  t.check(seen.every(function (one) {
    return one === 'decides';
  }), 'F1. the guard sees every way of asking the display helper, and names ' +
      'the function that asks', JSON.stringify(seen));
  t.check(planted('return ownership.identityOf(who).keys;') === '' &&
          planted('// stats.identityKeyOf(who)') === '',
          'F2. and neither another module\'s identityOf() nor a comment', '');

  // The image strips the sources; `/usr/src/sts-source` is not read here, so
  // a stripped tree is asked about the compiled files.
  const strangers = [];
  const unused = [];
  sources('', []).forEach(function (name) {
    const source = fs.readFileSync(path.join(ROOT, name), 'utf8');
    if (!/identity(Key)?Of/.test(source)) {
      return;
    }
    const allowed = DISPLAY[name] ||
      DISPLAY[name.replace(/\.js$/, '.ts')] || {};
    const uses = usesOf(source, name === 'common/admin_stats.js');
    uses.forEach(function (one) {
      if (!allowed[one]) {
        strangers.push(name + ' ' + one + '()');
      }
    });
    Object.keys(allowed).forEach(function (one) {
      if (uses.indexOf(one) < 0) {
        unused.push(name + ' ' + one + '()');
      }
    });
  });
  t.check(strangers.length === 0, 'F3. nobody else asks it: a function that ' +
          'decides, or reads or writes a person\'s entry, asks ' +
          'helpers.personKeyOf()', strangers.join(', '));
  t.check(unused.length === 0, 'F4. and every function allowed to does',
          unused.join(', '));
  log.debug("Leaving guard().");
}

function run(t) {
  log.debug("Entering run().");
  inAChild(t).forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  guard(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'person_name_resolution',
  describe: 'a person is read by the whole name the directory holds: groups, ' +
            'claims, consent, account state, credentials, sessions and ' +
            'sign-out of two people whose names differ by a domain',
  run: run
};
