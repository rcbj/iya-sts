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
//   E. THE GUARD: `admin_stats.js`'s `identityOf()` and `identityKeyOf()`
//      split a name for a page and for counting. Only the files listed here
//      ask them, and a file that decides may not.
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

// Who may ask the display helper, and what for. A file added here draws a
// page or counts; one that decides asks `helpers.personKeyOf()`.
const DISPLAY = {
  'common/admin_stats.js': 'defines it',
  'common/delegation.js': 'the register of delegation acts a page draws',
  'common/user_graph.ts': 'the picture of one person',
  'common/credential_graph.ts': 'the picture of one credential',
  'admin-core/admin_views.ts': 'the two pictures\' search boxes'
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
      same(live(s1), false, 'C6. an administrator may still name a person ' +
           'by a principal of this Kerberos realm');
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

function guard(t) {
  log.debug("Entering guard().");
  // The image strips the sources; `/usr/src/sts-source` is not read here, so
  // a stripped tree is asked about the compiled files.
  const askers = sources('', []).filter(function (name) {
    const code = fs.readFileSync(path.join(ROOT, name), 'utf8')
      .split('\n').filter(function (line) {
        return !/^\s*(\/\/|\*|\/\*)/.test(line);
      }).join('\n');
    return /\bidentityKeyOf\s*\(|\bstats(\(\))?\.identityOf\s*\(/.test(code);
  });
  t.check(askers.length > 0, 'E1. the scan finds who asks the display helper',
          'none');
  const strangers = askers.filter(function (name) {
    return !DISPLAY[name] && !DISPLAY[name.replace(/\.js$/, '.ts')];
  });
  t.check(strangers.length === 0, 'E2. and nobody else does: a module that ' +
          'decides, or reads or writes a person\'s entry, asks ' +
          'helpers.personKeyOf()', strangers.join(', '));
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
