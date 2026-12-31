// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_link_mail.js
//
// ===========================================================================
// A PERSON IS TOLD WHEN A PARTNER IS LINKED TO THEM OR UNLINKED, AND WHEN A
// KEY THAT SIGNS THEM IN IS ADDED (ASVS 5.0.0 6.3.7), in a child process with
// the whole stack: every line `mail_uses.ts`'s `credentialChanged()` is told
// is recorded, and the last check reads a captured message.
//
//   1. An administrator's link, and its removal, through the admin act: one
//      `federation-link` line each, by an administrator, labelled with the
//      relationship's name and never the partner's subject.
//   2. The person's own act is told as theirs.
//   3. SCIM's write of the entry: a link added is told; the second write of
//      a create (`completesCreate`) is not.
//   4. A writer that tells the person itself (`notice: false`) adds no line,
//      and neither does a write that moves no link.
//   5. A sign-in that links an EXISTING person is told once, as made by them
//      at sign-in; the next one through the same link is not, and an entry
//      the sign-in created is not.
//   6. A self-issued key enrolled and removed, and a HOBA key registered.
//   7. The message itself.
//   8. A link withdrawn by its provider is told as the provider's act.
// ===========================================================================
delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'federation_link_mail',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.NC_ROOT;
  const OUT = process.env.NC_OUT;
  const findings = [];
  const S = JSON.stringify;
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const nodeCrypto = require('crypto');
    const realms = require(ROOT + '/common/realms');
    const config = require(ROOT + '/common/config');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const uses = require(ROOT + '/common/mail_uses');
    const mail = require(ROOT + '/common/mail');
    const federation = require(ROOT + '/federation/federation');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const siop = require(ROOT + '/oid4vc/siop');
    const scimAuth = require(ROOT + '/scim/scim_auth');
    const told = [];
    const original = uses.credentialChanged;
    uses.credentialChanged = function (item) {
      told.push(Object.assign({}, item));
      return original.apply(uses, arguments);
    };
    // What was told since the last call.
    const lines = function () {
      return told.splice(0);
    };
    const is = function (line, who, kind, change, by, label) {
      return !!line && line.username === who && line.kind === kind &&
             line.change === change && line.by === by &&
             (label === undefined || line.label === label);
    };
    const WHO = 'flm-kim';
    const ISS = 'https://partner.test';
    const value = function (sub) {
      return 'flm-rel ' + ISS + ' ' + sub;
    };
    await realms.run(realms.DEFAULT_REALM, async function () {
      config.setOverride('mail.transport', 'capture');
      ldap.createUser(WHO, { invent: false, attributes: {
        cn: 'Kim', givenName: 'Kim', sn: 'Kim',
        mail: 'flm-kim@example.test' } });
      const rel = federation.create({ fedId: 'flm-rel',
        fedName: 'Partner Works', fedRole: 'service-provider',
        fedProtocol: 'oidc', fedPeer: ISS });
      note(rel && rel.ok !== false, '0. a relationship', S(rel && rel.errors));
      lines();

      // 1.
      const act = function (action) {
        return audit.withSource({ actor: 'flm-admin' }, function () {
          return actions.usersAction({ action: action, user: WHO,
            relationship: 'flm-rel', subject: 'secret-subject-1' },
            { actor: 'flm-admin', via: 'api' });
        });
      };
      const linked = await act('federation-link');
      let got = lines();
      note(linked && linked.ok && got.length === 1 &&
           is(got[0], WHO, 'federation-link', 'added', 'admin',
              'Partner Works') && S(got).indexOf('secret-subject') < 0,
           '1a. an administrator linking a partner is one line, by the ' +
           'relationship\'s name', S([linked, got]));
      const again = await act('federation-link');
      note(again && again.ok && lines().length === 0,
           '1b. a link already there is no line', S(again));
      const unlinked = await act('federation-unlink');
      got = lines();
      note(unlinked && unlinked.ok && got.length === 1 &&
           is(got[0], WHO, 'federation-link', 'removed', 'admin',
              'Partner Works'),
           '1c. and unlinking it one more', S([unlinked, got]));

      // 2.
      audit.withSource({ actor: WHO }, function () {
        federation.writeFederationLink(WHO, value('s2'), true, {});
      });
      got = lines();
      note(got.length === 1 &&
           is(got[0], WHO, 'federation-link', 'added', 'user'),
           '2. the person\'s own link is told as theirs', S(got));

      // 3.
      const entry = function (who) {
        return ldap.objectFor(who).entry;
      };
      const person = ldap.readPerson(entry(WHO).dn);
      const attributes = Object.assign({}, person.attributes);
      Object.keys(attributes).forEach(function (name) {
        if (name.toLowerCase() === 'federationlink') {
          delete attributes[name];
        }
      });
      const withLinks = function (subs) {
        return Object.assign({}, attributes,
          { federationLink: subs.map(value) });
      };
      const wrote = ldap.writePerson(entry(WHO).dn, withLinks(['s2', 's3']),
                                     { mailSource: 'scim' });
      got = lines().filter(function (one) {
        return one.kind === 'federation-link';
      });
      note(wrote.ok && got.length === 1 &&
           is(got[0], WHO, 'federation-link', 'added', 'admin'),
           '3a. a link SCIM adds to a person is told', S([wrote.ok, got]));
      ldap.writePerson(entry(WHO).dn, withLinks(['s2', 's3', 's4']),
                       { mailSource: 'scim', completesCreate: true });
      got = lines();
      note(got.length === 0, '3b. one written as part of a create is not',
           S(got));

      // 4.
      federation.writeFederationLink(WHO, value('s5'), true,
                                     { notice: false });
      ldap.performOperation('modify', { dn: entry(WHO).dn, boundDn: '',
        channel: 'ldaps', changes: [{ operation: 'replace', modification: {
          type: 'title', values: ['Dr'] } }] });
      got = lines();
      note(got.length === 0, '4. a writer that tells the person itself, and ' +
           'a write that moves no link, add none', S(got));

      // 5.
      const signIn = function (who, sub) {
        return ldap.autoCreateUser({ key: who, protocol: 'oidc',
          federation: { id: 'flm-rel', peer: ISS, link: value(sub),
                        attributes: {} } });
      };
      signIn(WHO, 's6');
      got = lines();
      note(got.length === 1 &&
           is(got[0], WHO, 'federation-link', 'added', 'user',
              'Partner Works'),
           '5a. a sign-in that links an existing person is told once, as ' +
           'made at sign-in', S(got));
      signIn(WHO, 's6');
      note(lines().length === 0, '5b. the next through that link is not');
      signIn('flm-new', 's7');
      got = lines();
      note(got.length === 0 && !!ldap.objectFor('flm-new'),
           '5c. nor is an entry the sign-in made', S(got));

      // What the person was sent, each message's text in order: the signals
      // reach the mail uses' own instance, which the recorder above is not on.
      const texts = async function (who) {
        const out = [];
        for (const row of mail.list({ username: who || WHO })) {
          if (row.template === 'credential-changed') {
            // The text is shown once captured. The send makes an attempt of
            // its own, which may hold the claim, so that one is waited for.
            for (let i = 0; i < 100 &&
                 (mail.message(row.id) || {}).state === 'pending'; i++) {
              await mail.attempt(row.realm || realms.currentId(), row.id);
              await new Promise(function (resolve) {
                setTimeout(resolve, 20);
              });
            }
            out.push(String((mail.message(row.id) || {}).text || ''));
          }
        }
        return out;
      };
      const count = async function (pattern, who) {
        return (await texts(who)).filter(function (text) {
          return pattern.test(text);
        }).length;
      };

      // 6.
      const jwk = nodeCrypto.generateKeyPairSync('ec',
        { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
      const subject = S({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
      siop.enrol(WHO, subject, 'phone', 'self (SIOPv2)');
      siop.remove(WHO, subject, 'flm-admin');
      note(await count(/, by you[^:]*: self-issued ID key “phone” added/) ===
             1 &&
           await count(/administrator: self-issued ID key “phone” removed/) ===
             1,
           '6a. a self-issued key enrolled, and removed by an administrator, ' +
           'are a message each', S(await texts()));
      const pem = nodeCrypto.generateKeyPairSync('rsa',
        { modulusLength: 2048 }).publicKey.export({ type: 'spki',
                                                    format: 'pem' });
      const reg = scimAuth.registerHobaKey({ method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pub: pem, username: WHO,
                                    kid: 'flm-kid' }).toString() });
      note(reg.ok && await count(/sign-in: HOBA key “flm-kid” added/) === 1,
           '6b. a HOBA key registered', S([reg.status, await texts()]));

      // 8. BY THE PROVIDER: its own notification withdraws the link, in the
      // process's own name, and the notice says who did it. Another person,
      // since one change is one message a minute (`mail.dedupWindowS`).
      const sp = require(ROOT + '/federation/federation_sp');
      const partner = federation.get ? federation.get('flm-rel') : null;
      ldap.createUser('flm-lee', { invent: false, attributes: {
        cn: 'Lee', givenName: 'Lee', sn: 'Lee',
        mail: 'flm-lee@example.test' } });
      federation.writeFederationLink('flm-lee', value('s8'), true,
                                     { notice: false });
      lines();
      const gone = audit.withSource({ actor: 'system' }, function () {
        return sp.FederationSp.prototype.unlinkHere.call(
          { deps: sp.FederationSp.defaultDeps() },
          partner || { fedId: 'flm-rel', fedPeer: ISS }, 'account-delete',
          's8');
      });
      got = lines();
      note(gone.people === 1 && gone.unlinked === 1 && got.length === 1 &&
           is(got[0], 'flm-lee', 'federation-link', 'removed', 'provider',
              'Partner Works') &&
           await count(/provider[^:]*: linked sign-in provider “Partner Works” removed/,
                       'flm-lee') === 1,
           '8. a link its provider withdraws is told as the provider\'s act',
           S([gone, got, await texts('flm-lee')]));

      // 9. One batch, two actors: a message each.
      ldap.createUser('flm-ivo', { invent: false, attributes: {
        cn: 'Ivo', givenName: 'Ivo', sn: 'Ivo',
        mail: 'flm-ivo@example.test' } });
      const uses = require(ROOT + '/common/mail_uses');
      uses.batch(function () {
        ['user', 'provider'].forEach(function (by, index) {
          uses.credentialChanged({ username: 'flm-ivo', by: by,
            kind: 'federation-link', change: 'removed',
            label: 'Works ' + index });
        });
      });
      note(await count(/“Works 0” removed/, 'flm-ivo') === 1 &&
           await count(/provider[^:]*: linked sign-in provider “Works 1” removed/,
                       'flm-ivo') === 1 &&
           (await texts('flm-ivo')).every(function (text) {
             return !(/Works 0/.test(text) && /Works 1/.test(text));
           }),
           '9. a provider\'s change and the person\'s own are two messages',
           S(await texts('flm-ivo')));

      // 7.
      const all = await texts();
      note(all.some(function (text) {
        return /linked sign-in provider “Partner Works” added/.test(text) &&
               /by an administrator/.test(text);
      }) && all.every(function (text) {
        return text.indexOf('secret-subject') < 0;
      }), '7. the message names the provider, what changed and by whom, and ' +
          'not the partner\'s subject', S(all));
    });
  })().then(function () {
    require('fs').writeFileSync(OUT, S(findings));
    process.exit(0);
  }, function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
    require('fs').writeFileSync(OUT, S(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'federation_link_mail-' +
                        process.pid + '-' + require('crypto').randomBytes(8)
                          .toString('hex') + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|ADMIN_|CONFIG_FILE$)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', NC_ROOT: ROOT,
                                  NC_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

module.exports = {
  name: 'federation_link_mail',
  describe: 'a partner linked to a person or unlinked, a self-issued key ' +
            'and a HOBA key are told to the person (ASVS 5.0.0 6.3.7)',
  run: async function (t) {
    log.debug("Entering run().");
    inAChild(t);
    log.debug("Leaving run().");
  }
};
