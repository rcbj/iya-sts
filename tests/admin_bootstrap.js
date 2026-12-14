// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/admin_bootstrap.js — THE BOOTSTRAP ADMINISTRATOR (2026-09-13).
//
// `admin.bootstrapUsername` in the default realm: seeded at startup into both
// console roles, forced to change its password at the sign-in screen, the
// account whose first console sign-in ends the window in which every
// signed-in person may use the console, and impossible to delete.
//
// In a CHILD PROCESS, for `oauth_oid4vc_hardcoded.js`'s reason: it loads the
// whole protocol stack, flips `global.mode`, and seeds a default realm that
// every other file in `run.js`'s one process shares — a seeded roster left
// behind would change what the empty-roster tests elsewhere mean.
//
// The claims:
//
//   1. Seeding makes the account, puts it in both groups and flags pwdReset;
//      a second seed changes nothing.
//   2. Until it signs in to the console, a person holding no role is OPEN;
//      the account itself holds both roles by membership.
//   3. A sign-in through another realm does not close the window; the
//      default realm's does, and a person holding no role is then refused.
//   4. A roster that already names somebody else is not re-opened by seeding.
//   5. The account cannot be deleted in the default realm; an ordinary person
//      can, and a trust realm's `admin` is an ordinary person there.
//   6. PRODUCT MODE: a correct password flagged pwdReset is refused at a door
//      that cannot ask for a new one, and accepted where it can.
//   7. OVER HTTP: the sign-in screen draws the change step before any session,
//      refuses a mismatch, and a new password resumes the sign-in and clears
//      the flag — and in product mode the password policy applies.
//  10. A generated password file survives the start that wrote it and is
//      removed by a later start. A removal that fails is STS-AUTHN-0567.
//
// The console's own sign-in over the authorization code flow needs the
// service's real port for its back channel; it was driven against an isolated
// instance by hand, and is not repeated here.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'admin_bootstrap',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.AB_ROOT;
  const OUT = process.env.AB_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function request(port, method, urlPath, form, cookie) {
    return new Promise(function (resolve) {
      const body = form ? new URLSearchParams(form).toString() : '';
      const headers = {};
      if (cookie) {
        headers.cookie = cookie;
      }
      if (method !== 'GET') {
        headers['content-type'] = 'application/x-www-form-urlencoded';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          resolve({ status: res.statusCode, headers: res.headers,
                    text: text });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const credentials = require(ROOT + '/common/credentials');
    const ldapServer = require(ROOT + '/ldap/ldap_server');

    const inDefault = function (fn) {
      return realms.run(realms.DEFAULT_REALM, fn);
    };

    // ======================================================================
    // 8. A BOOTSTRAP PASSWORD THE OPERATOR SUPPLIED (2026-09-17) — a child of
    // its own, because it needs product mode BEFORE anything has a
    // credential, which is the one moment `bootstrap()` acts in, and the
    // parts above give the default realm an administrator.
    //
    // The claims are the three the setting makes: the configured value is
    // what the account gets, the log does NOT carry it, and a value the
    // password policy refuses is refused rather than quietly replaced with a
    // generated one.
    // ======================================================================
    if (process.env.AB_PART === 'configured') {
      config.setOverride('global.mode', 'product');
      config.setOverride('authn.allowOptionalSecondFactor', 'true');
      config.setOverride('authn.allowOptionalAttestedHardware', 'true');

      // WHAT THE PROCESS PRINTED WHILE THE BOOTSTRAP RAN. bunyan writes to
      // stdout, so this is the whole of what an operator would find in
      // CloudWatch — which is exactly the claim being tested, and it cannot
      // be tested by asking the function what it returned.
      let printed = '';
      const realWrite = process.stdout.write.bind(process.stdout);
      process.stdout.write = function (chunk) {
        printed += String(chunk);
        return true;
      };
      let ran;
      try {
        ran = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
      } finally {
        // Restored in a `finally` so that a throw inside the bootstrap does
        // not leave this child unable to report anything at all.
        process.stdout.write = realWrite;
      }
      // Read from the SETTING and not from the environment variable behind
      // it: what section 8a claims is that the account gets what the service
      // was configured with.
      const supplied = String(config.value('admin.bootstrapPassword') || '');
      const verified = inDefault(function () {
        return credentials.verify('admin', supplied,
                                  { via: 'the sign-in screen',
                                    allowPasswordReset: true });
      });
      note(ran.ran === true && ran.supplied === true && verified.ok === true,
           '8a. the configured password is what the bootstrap account gets',
           JSON.stringify([ran, verified.ok, verified.reason]));
      note(printed.indexOf(supplied) === -1 && printed.length > 0,
           '8b. and it is NOT printed — the log says where it came from and ' +
           'not what it is',
           JSON.stringify({ printedChars: printed.length,
                            carriesIt: printed.indexOf(supplied) !== -1 }));
      note(printed.indexOf('admin.bootstrapPassword') !== -1,
           '8c. the announcement names the setting, so a reader knows where ' +
           'to look for the value');

      require('fs').writeFileSync(OUT, JSON.stringify(findings));
      process.exit(0);
    }

    // ======================================================================
    // 8e. A HASH IN PLACE OF THE PASSWORD (ASVS 5.0.0 13.3.1): the setting
    // holds a `$scrypt$` value, the account gets exactly that hash, and the
    // password it was made from signs in.
    // ======================================================================
    if (process.env.AB_PART === 'hashed') {
      config.setOverride('global.mode', 'product');
      config.setOverride('authn.allowOptionalSecondFactor', 'true');
      config.setOverride('authn.allowOptionalAttestedHardware', 'true');
      const ran = inDefault(function () {
        return credentials.bootstrap({ username: 'admin' });
      });
      const verified = inDefault(function () {
        return credentials.verify('admin', process.env.AB_PLAIN,
                                  { via: 'the sign-in screen',
                                    allowPasswordReset: true });
      });
      note(ran.ran === true && ran.supplied === true && verified.ok === true,
           '8e. a password hash in admin.bootstrapPassword is stored as it ' +
           'stands, and the password it was made from signs in',
           JSON.stringify([ran, verified.ok, verified.reason]));
      require('fs').writeFileSync(OUT, JSON.stringify(findings));
      process.exit(0);
    }

    // ======================================================================
    // 9. A CONFIGURED PASSWORD THE POLICY REFUSES (2026-09-17) — a child of
    // its own because the setting is RESTART-ONLY: it is read once, at the
    // one moment the bootstrap acts, so an override set while running is a
    // value nothing reads. The first attempt at this section set one and
    // measured the previous child's password instead.
    // ======================================================================
    if (process.env.AB_PART === 'refused') {
      config.setOverride('global.mode', 'product');
      config.setOverride('authn.allowOptionalSecondFactor', 'true');
      config.setOverride('authn.allowOptionalAttestedHardware', 'true');
      let printed = '';
      const realWrite = process.stdout.write.bind(process.stdout);
      process.stdout.write = function (chunk) {
        printed += String(chunk);
        return true;
      };
      let refused;
      try {
        refused = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
      } finally {
        process.stdout.write = realWrite;
      }
      const weak = String(config.value('admin.bootstrapPassword') || '');
      const nobody = inDefault(function () {
        return credentials.verify('admin', weak,
                                  { via: 'the sign-in screen',
                                    allowPasswordReset: true });
      });
      note(refused.ran === false && nobody.ok !== true,
           '9a. a configured password the policy refuses creates no account',
           JSON.stringify([refused, nobody.ok, nobody.reason]));
      note(printed.indexOf('STS-AUTHN-0205') !== -1,
           '9b. and says so under its own error code',
           JSON.stringify({ printedChars: printed.length }));
      note(printed.indexOf('SHOWN ONCE AND NEVER AGAIN') === -1,
           '9c. and NOT by generating one instead — which would put a ' +
           'working credential in the log of a deployment that asked for it ' +
           'not to be there');
      require('fs').writeFileSync(OUT, JSON.stringify(findings));
      process.exit(0);
    }

    // ======================================================================
    // 10. THE PASSWORD FILE DOES NOT SURVIVE A LATER START.
    //
    // The first start writes it, one file per realm (#1969). The same
    // process leaves it. A later start — a credential already held, and this
    // process did not write the file — removes it once the password in it no
    // longer opens its account, and leaves it while it still does, so a node
    // starting beside the one that wrote it does not delete the only copy. A
    // path that is a directory cannot be unlinked (STS-AUTHN-0567) and the
    // start continues.
    // ======================================================================
    if (process.env.AB_PART === 'file-kept' ||
        process.env.AB_PART === 'file-removed') {
      const fs = require('fs');
      const os = require('os');
      const path = require('path');
      // persistence.dataDir is restart-only, so setOverride() refuses it.
      // The directory is what the process was started with; this stands in
      // for that value, as tests/asvs_product_limits.js does.
      const realValue = config.value;
      let bootDir = null;
      config.value = function (key) {
        if (bootDir && key === 'persistence.dataDir') {
          return bootDir;
        }
        if (key === 'admin.logBootstrapPassword') {
          return false;
        }
        return realValue.call(this, key);
      };
      const freshDir = function () {
        return fs.mkdtempSync(path.join(os.tmpdir(), 'ab-boot-'));
      };
      const passwordFile = function (dir) {
        return path.join(path.resolve(dir), 'bootstrap-admin-password');
      };
      if (process.env.AB_PART === 'file-kept') {
        config.setOverride('global.mode', 'development');
        const devDir = freshDir();
        const devFile = passwordFile(devDir);
        fs.writeFileSync(devFile, 'admin:not-a-product-password\n',
                         { mode: 0o600 });
        const devRan = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
        note(devRan.ran === false && fs.existsSync(devFile),
             '10a. development mode leaves the bootstrap password file',
             JSON.stringify({ ran: devRan.ran,
                              exists: fs.existsSync(devFile) }));
        config.setOverride('global.mode', 'product');
        config.setOverride('authn.allowOptionalSecondFactor', 'true');
        config.setOverride('authn.allowOptionalAttestedHardware', 'true');
        bootDir = freshDir();
        const dir = bootDir;
        const file = passwordFile(dir);
        const first = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
        let mode = 0;
        let prefix = false;
        try {
          mode = fs.statSync(file).mode & 0o777;
          prefix = fs.readFileSync(file, 'utf8').indexOf('admin:') === 0;
        } catch (e) {
          // The assertion reports mode -1 when the file is not there.
          mode = -1;
        }
        note(first.ran === true && prefix && mode === 0o600,
             '10b. a generated password is written to ' +
             'bootstrap-admin-password',
             JSON.stringify({ ran: first.ran, mode: mode, prefix: prefix }));
        const second = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
        note(second.ran === false && fs.existsSync(file),
             '10c. the same start does not remove a file it just wrote',
             JSON.stringify({ ran: second.ran, why: second.why,
                              exists: fs.existsSync(file) }));
        // ONE FILE PER REALM (#1969): a trust realm's password goes beside
        // the default realm's rather than over it.
        const fileRealm = realms.create({ id: 'abfile', name: 'abfile' });
        const realmFile = realms.run(fileRealm.realm, function () {
          return credentials.writeBootstrapPassword('realm-admin',
                                                    'realm-secret');
        });
        let defaultText = '';
        let realmText = '';
        try {
          defaultText = fs.readFileSync(file, 'utf8');
          realmText = fs.readFileSync(realmFile, 'utf8');
        } catch (e) {
          // The assertion reports what was read; '' when a file is absent.
          defaultText = defaultText || '';
        }
        note(realmFile === file + '-abfile' &&
             defaultText.indexOf('admin:') === 0 &&
             realmText === 'realm-admin:realm-secret\n',
             '10g. a trust realm\'s password is written to a file of its own ' +
             'and leaves the default realm\'s',
             JSON.stringify({ realmFile: realmFile,
                              defaultKept: defaultText.indexOf('admin:') === 0,
                              realmText: realmText === 'realm-admin:' +
                                         'realm-secret\n' }));
        require('fs').writeFileSync(OUT, JSON.stringify(findings));
        process.exit(0);
      }
      config.setOverride('global.mode', 'product');
      config.setOverride('authn.allowOptionalSecondFactor', 'true');
      config.setOverride('authn.allowOptionalAttestedHardware', 'true');
      const made = inDefault(function () {
        ldapServer.createUser('someone-ab', { invent: false, attributes: {
          cn: 'someone-ab', givenName: 'Some', sn: 'One',
          mail: 'someone-ab@example.test' } });
        return credentials.setPassword('someone-ab',
          'A-long-enough-probe-passphrase-77');
      });
      note(made.ok === true, '10-pre. somebody already holds a credential',
           JSON.stringify(made.errors || made));
      bootDir = freshDir();
      const dir = bootDir;
      const file = passwordFile(dir);
      fs.writeFileSync(file, 'someone-ab:leftover-secret\n', { mode: 0o600 });
      let printed = '';
      const realWrite = process.stdout.write.bind(process.stdout);
      process.stdout.write = function (chunk) {
        printed += String(chunk);
        return true;
      };
      let removed;
      try {
        removed = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
      } finally {
        process.stdout.write = realWrite;
      }
      note(removed.ran === false && !fs.existsSync(file) &&
           printed.indexOf('leftover-secret') === -1,
           '10d. a later start removes the bootstrap password file, and ' +
           'does not log the password',
           JSON.stringify({ ran: removed.ran, why: removed.why,
                            exists: fs.existsSync(file),
                            loggedSecret: printed.indexOf('leftover-secret') !==
                                          -1 }));
      // THE FILE STAYS WHILE ITS PASSWORD STILL OPENS THE ACCOUNT (#1969).
      // It is what a node that won the claim just after another node
      // bootstrapped finds on a data directory they share: the file that node
      // has only just written, which nobody has read yet.
      fs.writeFileSync(file, 'someone-ab:A-long-enough-probe-passphrase-77\n',
                       { mode: 0o600 });
      const kept = inDefault(function () {
        return credentials.bootstrap({ username: 'admin' });
      });
      note(kept.ran === false && fs.existsSync(file),
           '10f. a later start leaves a file whose password still opens its ' +
           'account',
           JSON.stringify({ ran: kept.ran, why: kept.why,
                            exists: fs.existsSync(file) }));
      try {
        fs.unlinkSync(file);
      } catch (e) {
        // 10f failed and the file is gone already. The directory below is
        // what the next start cannot unlink.
        log.debug('Caught removing the 10f file: ' +
                  ((e && e.message) || e));
      }
      // A directory, so unlink fails for every user, including root.
      fs.mkdirSync(file);
      printed = '';
      process.stdout.write = function (chunk) {
        printed += String(chunk);
        return true;
      };
      let blocked;
      try {
        blocked = inDefault(function () {
          return credentials.bootstrap({ username: 'admin' });
        });
      } finally {
        process.stdout.write = realWrite;
      }
      note(blocked.ran === false && fs.existsSync(file) &&
           printed.indexOf('STS-AUTHN-0567') !== -1,
           '10e. a file that cannot be removed is logged under ' +
           'STS-AUTHN-0567 and the start continues',
           JSON.stringify({ ran: blocked.ran, exists: fs.existsSync(file),
                            printed: printed.indexOf('STS-AUTHN-0567') !==
                                     -1 }));
      require('fs').writeFileSync(OUT, JSON.stringify(findings));
      process.exit(0);
    }

    // ======================================================================
    // 4. AN ALREADY-ADMINISTERED ROSTER IS NOT RE-OPENED — a child of its own,
    // because it needs a default realm in which somebody held a role BEFORE
    // anything was seeded, and `admin.bootstrapUsername` is restart-only.
    // ======================================================================
    if (process.env.AB_PART === 'administered') {
      // The operator who administered it is a PERSON (2026-11-11): a console
      // role is granted only to somebody with an entry (STS-ADMIN-0920), so
      // they are made first, as an operator would have been.
      const operator = inDefault(function () {
        ldapServer.createUser('operator-ab', {});
        return rbac.grant('operator-ab', 'write', { via: 'test' });
      });
      note(operator.ok && operator.changed,
           '4-pre. the roster names an operator who exists',
           JSON.stringify(operator));
      const administered = inDefault(function () {
        return rbac.seedBootstrapAdministrator();
      });
      note(administered.ran && administered.created &&
           administered.windowClosed &&
           inDefault(function () { return rbac.rolesOf('admin').write; }) &&
           !inDefault(function () {
             return rbac.rolesOf('stranger-ab').open;
           }) &&
           !!inDefault(function () { return rbac.bootstrapState().claimedAt; }),
           '4a. seeding over a roster that names somebody else gives the ' +
           'account both roles and does not open the console',
           JSON.stringify(administered));
      require('fs').writeFileSync(OUT, JSON.stringify(findings));
      process.exit(0);
    }

    // ======================================================================
    // 1. SEEDING
    // ======================================================================
    const seeded = inDefault(function () {
      return rbac.seedBootstrapAdministrator();
    });
    const state = inDefault(function () { return rbac.bootstrapState(); });
    note(seeded.ran && seeded.created && state.seeded && !state.claimedAt,
         '1a. the bootstrap administrator is created and marked seeded',
         JSON.stringify([seeded, state]));
    const adminRoles = inDefault(function () { return rbac.rolesOf('admin'); });
    note(adminRoles.read && adminRoles.write && !adminRoles.open,
         '1b. it holds both roles by membership, not by the open console',
         JSON.stringify(adminRoles));
    note(inDefault(function () {
      return credentials.passwordResetRequired('admin');
    }), '1c. and its password must be changed (pwdReset)');
    const again = inDefault(function () {
      return rbac.seedBootstrapAdministrator();
    });
    note(again.ran && !again.created && !again.windowClosed,
         '1d. a second seed creates nothing and closes nothing',
         JSON.stringify(again));

    // ======================================================================
    // 2. OPEN UNTIL IT SIGNS IN
    // ======================================================================
    const visitor = inDefault(function () {
      return rbac.rolesOf('visitor-ab');
    });
    note(visitor.open && visitor.read && visitor.write,
         '2a. a person holding no role may use the console while it has not ' +
         'signed in, although the roster is not empty',
         JSON.stringify(visitor));
    note(inDefault(function () { return rbac.describe().openToAnyone; }),
         '2b. and the roster view reports the console open to anyone');

    // ======================================================================
    // 3. THE CLAIM
    // ======================================================================
    const viaRealm = inDefault(function () {
      return rbac.noteConsoleSignIn('admin', { derivedFromRealm: 'acme' },
                                    realms.DEFAULT_ID);
    });
    const viaOther = inDefault(function () {
      return rbac.noteConsoleSignIn('visitor-ab', {}, realms.DEFAULT_ID);
    });
    note(!viaRealm && !viaOther &&
         inDefault(function () { return rbac.rolesOf('visitor-ab').open; }),
         '3a. a sign-in through another realm, or by anybody else, does not ' +
         'close the window', JSON.stringify([viaRealm, viaOther]));
    const claimed = inDefault(function () {
      return rbac.noteConsoleSignIn('admin', {}, realms.DEFAULT_ID);
    });
    const after = inDefault(function () { return rbac.rolesOf('visitor-ab'); });
    note(claimed && !after.open && !after.read && !after.write,
         '3b. the default realm\'s own sign-in closes it, and a person holding ' +
         'no role is then refused', JSON.stringify([claimed, after]));
    note(inDefault(function () {
      return rbac.rolesOf('admin').write && !rbac.describe().openToAnyone;
    }), '3c. the administrator keeps its roles and the view reports it closed');
    const reseed = inDefault(function () {
      return rbac.seedBootstrapAdministrator();
    });
    note(!reseed.ran, '3d. a seed after the claim leaves it alone',
         JSON.stringify(reseed));

    // ======================================================================
    // 5. IT CANNOT BE DELETED
    // ======================================================================
    const adminDn = inDefault(function () { return rbac.bootstrapState().dn; });
    const refusedDelete = inDefault(function () {
      return ldapServer.deletePerson(adminDn);
    });
    note(refusedDelete.ok === false && refusedDelete.reason === 'protected' &&
         !!inDefault(function () { return rbac.bootstrapState().dn; }),
         '5a. the default realm\'s bootstrap administrator is not deleted',
         JSON.stringify(refusedDelete));
    inDefault(function () { return ldapServer.createUser('plain-ab', {}); });
    const plainDelete = inDefault(function () {
      return ldapServer.deletePerson('uid=plain-ab,' + ldapServer.usersDn());
    });
    note(plainDelete.ok === true, '5b. an ordinary person still is',
         JSON.stringify(plainDelete));
    realms.create({ id: 'abrealm' });
    const realmAdmin = realms.run(realms.get('abrealm'), function () {
      ldapServer.createUser('admin', {});
      return ldapServer.deletePerson('uid=admin,' + ldapServer.usersDn());
    });
    note(realmAdmin.ok === true,
         '5c. a trust realm\'s own "admin" is an ordinary person there',
         JSON.stringify(realmAdmin));

    // ======================================================================
    // 6. PRODUCT MODE: A FLAGGED PASSWORD AT A DOOR THAT CANNOT ASK
    // ======================================================================
    config.setOverride('global.mode', 'product');
    config.setOverride('authn.allowOptionalSecondFactor', 'true');
    config.setOverride('authn.allowOptionalAttestedHardware', 'true');
    const strong = 'Bootstrap-Strong-Pass-9!';
    const set = inDefault(function () {
      return credentials.setPassword('admin', strong, { generated: true });
    });
    inDefault(function () {
      return credentials.setPasswordResetRequired('admin', true);
    });
    const atBind = inDefault(function () {
      return credentials.verify('admin', strong, { via: 'an LDAP bind' });
    });
    const atScreen = inDefault(function () {
      return credentials.verify('admin', strong,
                                { via: 'the sign-in screen',
                                  allowPasswordReset: true });
    });
    note(set.ok && atBind.ok === false &&
         atBind.reason === 'password-reset-required' && atScreen.ok === true,
         '6a. product: a right password flagged pwdReset is refused at a door ' +
         'that cannot ask for a new one and accepted at the sign-in screen',
         JSON.stringify([set.ok, atBind, atScreen.reason]));
    const wrong = inDefault(function () {
      return credentials.verify('admin', 'not-it', { via: 'an LDAP bind' });
    });
    note(wrong.reason === 'wrong-password',
         '6b. and a wrong password is still just a wrong password',
         wrong.reason);

    // ======================================================================
    // 7. THE CHANGE STEP, OVER HTTP
    // ======================================================================
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    // PKCE ON EVERY REQUEST, INCLUDING THE DEVELOPMENT ONES (2026-09-17).
    // `ab-client` is registered below as a PUBLIC client (until #496 it was
    // never registered, and development created it because it was named), so
    // this service cannot see it to be confidential
    // and RFC 9700 section 2.1.1 requires PKCE of it. Product mode enforces
    // the BCP since public clients were allowed (`common/mode.js`,
    // `enforcesOauthSecurityBcp()`), so without this the product half of
    // section 7 got no `authn` id at all and failed at the step after.
    // Sending it in both modes keeps ONE helper rather than two that differ
    // in the parameter the mode is about.
    const VERIFIER = 'ab-verifier-0123456789-0123456789-0123456789';
    const CHALLENGE = require('crypto').createHash('sha256')
      .update(VERIFIER).digest('base64')
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const startSignIn = async function () {
      const r = await request(port, 'GET', '/oauth2/authorize?' +
        new URLSearchParams({ client_id: 'ab-client', response_type: 'code',
                              redirect_uri: 'https://rp.ab.example/cb',
                              scope: 'openid', state: 's',
                              code_challenge: CHALLENGE,
                              code_challenge_method: 'S256' }).toString());
      const location = String(r.headers.location || '');
      return (location.match(/[?&#]authn=([^&]+)/) || [])[1] || '';
    };
    const cookieOf = function (r) {
      return [].concat(r.headers['set-cookie'] || []).map(function (one) {
        return String(one).split(';')[0];
      }).filter(function (one) { return /^sts_session=./.test(one); })[0] ||
        '';
    };

    // `ab-client` IS REGISTERED FIRST (#496). Product mode serves only a
    // client registered ahead of time, and an entry development files
    // because a client was named is a sighting, not a registration — the
    // product half below got an unredirected 400 (STS-OAUTH-0947) and no
    // `authn` id. Registered before the development run, so that run does
    // not file it first.
    const abClient = inDefault(function () {
      return require(ROOT + '/common/applications').createApplication({
        identifier: 'ab-client', protocols: ['oauth2', 'oidc'],
        fields: { oauthClientId: 'ab-client',
                  oauthRedirectUri: ['https://rp.ab.example/cb'],
                  oauthTokenEndpointAuthMethod: 'none' } });
    });
    note(abClient && abClient.ok, 'precondition: ab-client is registered',
         JSON.stringify(abClient));

    // THE SIGN-IN SCREEN AND THE CHANGE STEP ARE A STATIC SURFACE OVER
    // `/authn-api` SINCE #571: the act answers the next step as JSON, and
    // `tests/tools/authn_screen.js` drives it as the page does.
    const screen = require(ROOT + '/tests/tools/authn_screen');
    const signInAt = function (authnId, password) {
      return screen.submit({ port: port, jar: {},
        at: '/authn/login?authn=' + authnId,
        fields: { action: 'login', username: 'admin', password: password } });
    };
    const changeAt = function (changeAt, chosen, again) {
      return screen.changePassword({ port: port, jar: {}, at: changeAt,
        fields: { new_password: chosen, confirm_password: again } });
    };

    // Development first: any password, the change page, a mismatch, success.
    config.clearOverride('global.mode');
    let authnId = await startSignIn();
    let r = await signInAt(authnId, 'anything-at-all');
    const changeLocation = r.next === 'password-change' ? r.location : '';
    note(r.next === 'password-change' &&
         /^\/authn\/password-change(?:\?app=[^#]*)?[?#]change=/.test(changeLocation) &&
         !cookieOf(r),
         '7a. the sign-in screen answers the change step (next: ' +
         'password-change) and starts no session',
         r.apiStatus + ' ' + r.text.slice(0, 160));
    r = await changeAt(changeLocation, 'one-Pass-1!', 'two-Pass-1!');
    note(r.apiStatus === 400 && /not the same/.test(r.errors.join(' ')),
         '7b. two different passwords are refused and the step kept',
         r.apiStatus + ' ' + r.text.slice(0, 160));
    r = await changeAt(changeLocation, 'invalid', 'invalid');
    note(r.apiStatus === 400 && /reserved/.test(r.errors.join(' ')),
         '7c. the reserved refusal password is refused', r.apiStatus);
    r = await changeAt(changeLocation, 'Chosen-Pass-42!', 'Chosen-Pass-42!');
    // The resumed sign-in OFFERS the administrator a second factor (#246,
    // the authentication policy's `offer`), as its next step; ignored, as
    // rcbj asked of the tests for the time being. The set-up step is a page
    // of the sign-in surface since #572, its Ignore an act on `/authn-api`.
    r = await screen.ignoreOffer({ port: port, jar: {} }, r);
    note((r.status === HttpStatus.FOUND || r.status === HttpStatus.SEE_OTHER) &&
          !!cookieOf(r) &&
         /\/oauth2\/authorize/.test(String(r.headers.location || '')) &&
         !inDefault(function () {
           return credentials.passwordResetRequired('admin');
         }),
         '7d. a new password resumes the sign-in, starts the session and ' +
         'clears pwdReset', r.status + ' ' + r.headers.location);
    // A spent step has no view to draw (STS-AUTHN-0144), so its page has no
    // token to send a change with either.
    const spent = await screen.open({ port: port, jar: {},
                                      at: changeLocation });
    note(spent.status === HttpStatus.BAD_REQUEST && !spent.view,
         '7e. the step is spent',
         spent.status);

    // Product: the policy decides what a new password may be.
    //
    // AND THE REDIRECT URI IS REGISTERED FIRST (2026-09-17). Product mode
    // enforces RFC 9700 since it began allowing public clients, and section
    // 2.1 compares a redirect_uri by exact string against the ones REGISTERED
    // for the client. `ab-client` is never registered — development mode made
    // it because it was named — so in product mode its redirect URI matched
    // nothing and the authorization endpoint refused it before any sign-in.
    // That is the rule working; what this section tests is the change step,
    // so the URI is registered the way the refusal itself says to.
    config.setOverride('global.mode', 'product');
    config.setOverride('authn.allowOptionalSecondFactor', 'true');
    config.setOverride('authn.allowOptionalAttestedHardware', 'true');
    config.setOverride('oauth2.redirectUris', ['https://rp.ab.example/cb']);
    inDefault(function () {
      credentials.setPassword('admin', strong, { generated: true });
      return credentials.setPasswordResetRequired('admin', true);
    });
    authnId = await startSignIn();
    r = await signInAt(authnId, 'wrong-one');
    note(r.next === 'refused' && r.next !== 'password-change',
         '7f. product: a wrong password never reaches the change step',
         r.apiStatus + ' ' + r.next);
    authnId = await startSignIn();
    r = await signInAt(authnId, strong);
    const productChange = r.next === 'password-change' ? r.location : '';
    r = await changeAt(productChange, 'short', 'short');
    note(productChange && r.apiStatus === 400 && r.next === 'refused' &&
         !cookieOf(r),
         '7g. product: the password policy refuses a weak new password on the ' +
         'change page', r.apiStatus + ' ' + r.text.slice(0, 160));
    config.clearOverride('global.mode');
    config.clearOverride('oauth2.redirectUris');

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t, part, extra) {
  log.debug("Entering inAChild(). part=" + part);
  const out = path.join(os.tmpdir(), 'admin-bootstrap-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|ADMIN_|CONFIG_FILE$)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', AB_ROOT: ROOT, AB_OUT: out,
                           AB_PART: part,
                           // tests/run.js turns the Pwned Passwords screen
                           // off for the whole run, and the strip above took
                           // that away: a product-mode child setting a
                           // password dialled api.pwnedpasswords.com.
                           STS_RISK_BREACH_CHECK: 'off' },
                         // The `clean` copy above strips every STS_ and
                         // ADMIN_ variable, which is what keeps one part's
                         // settings out of the next; a part that needs one
                         // passes it here, after the strip.
                         extra || {}),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the ' + part + ' child process ' +
                                        'reported its findings',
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

// A password that satisfies the default policy — twelve characters, an
// uppercase letter, a digit and a symbol — because the point of section 8 is
// what happens to a value the policy ACCEPTS. Section 8d supplies one it does
// not.
const SUPPLIED = 'Secrets-Manager-Put-This-Here-7!';

async function run(t) {
  log.debug("Entering run().");
  inAChild(t, 'main');
  inAChild(t, 'administered');
  // `info` and not the `fatal` the other two run at: section 8b asserts what
  // the bootstrap PRINTS, and a child whose service logger is silenced would
  // pass it without testing anything.
  inAChild(t, 'configured', { STS_LOG_LEVEL: 'info',
                              STS_ADMIN_BOOTSTRAP_PASSWORD: SUPPLIED });
  // The hash is made here, at the default policy's cost, from SUPPLIED.
  const stsCrypto = require(ROOT + '/common/crypto');
  inAChild(t, 'hashed', { AB_PLAIN: SUPPLIED,
                          STS_ADMIN_BOOTSTRAP_PASSWORD:
                            stsCrypto.hashPassword(SUPPLIED,
                              stsCrypto.passwordHashSpec()) });
  // `short` breaks three of the four default rules at once (length, an
  // uppercase letter, a digit) and is the shape of the mistake somebody makes
  // when they put a placeholder in a secret store.
  inAChild(t, 'refused', { STS_LOG_LEVEL: 'info',
                           STS_ADMIN_BOOTSTRAP_PASSWORD: 'short' });
  inAChild(t, 'file-kept');
  inAChild(t, 'file-removed', { LOG_LEVEL: 'info', STS_LOG_LEVEL: 'info' });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'bootstrap administrator',
  describe: 'the default realm\'s admin account: seeded into both roles, ' +
            'forced password change, the open console until it signs in, ' +
            'undeletable, and a bootstrap password an operator supplied ' +
            'rather than one generated into the log',
  run: run
};
