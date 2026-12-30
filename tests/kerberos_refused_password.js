// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos_refused_password.js
//
// ===========================================================================
// A PASSWORD REFUSED AT THE KDC IS IN THE FAILURE REGISTER, AND A RUN OF THEM
// IS TOLD TO THE PERSON (ASVS 5.0.0 6.3.5), in a child process with the whole
// stack, development mode, through `kdc.handleMessage()`.
//
//   1. A wrong PA-ENC-TIMESTAMP is ONE row about the person, by their `sub`,
//      under the Kerberos door and its own code.
//   2. What is not a refused password adds no row: a bare AS-REQ, the right
//      password, malformed padata, a timestamp twenty minutes old.
//   3. A computer account's wrong key is refused in the same words and adds
//      no row: nobody to tell.
//   4. As many as the sign-in limit allows are ONE mail to the person,
//      captured, and the next refusal in the window is no second one.
//   5. With `risk.recordFailures` off nothing is recorded, and the refusal
//      is the same.
//
// PA-ENCRYPTED-CHALLENGE and the OTP request's PIN need FAST armor and a
// product KDC: `kerberos_fast_otp.js` holds those rows.
// ===========================================================================
delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'kerberos_refused_password',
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
    const realms = require(ROOT + '/common/realms');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const mail = require(ROOT + '/common/mail');
    const riskStore = require(ROOT + '/risk/risk_store');
    const principals = require(ROOT + '/kerberos/krb5_principals.js');
    const kdc = require(ROOT + '/kerberos/krb5_kdc.js');
    const msgs = require(ROOT + '/kerberos/krb5_messages.js');
    const kbytes = require(ROOT + '/kerberos/krb5_bytes.js');
    const kcrypto = require(ROOT + '/kerberos/krb5_crypto.js');
    const REALM = principals.REALM;
    const DOOR = 'a Kerberos AS-REQ';
    const WHO = 'krp-kim';
    const settle = function () {
      return new Promise(function (resolve) {
        setTimeout(resolve, 100);
      });
    };
    const ask = async function (name, padata) {
      const reply = await kdc.handleMessage(Buffer.from(msgs.encKdcReq({
        msgType: msgs.MSG_TYPE.AS_REQ, padata: padata || [],
        reqBody: { kdcOptions: [],
                   cname: { type: name.length > 1 ? 3 : 1, name: name },
                   realm: REALM,
                   sname: { type: 2, name: ['krbtgt', REALM] },
                   till: new Date(Date.now() + 3600000), nonce: 4711,
                   etypes: [18] } })));
      await settle();
      return msgs.readKdcResponse(reply);
    };
    const stamped = async function (name, password, at) {
      const first = await ask(name);
      const info = msgs.readEtypeInfo2(first.error.eDataPaData
        .filter(function (one) {
          return one.type === msgs.PA_TYPE.ETYPE_INFO2;
        })[0].value).filter(function (one) {
          return one.etype === 18;
        })[0];
      const profile = kcrypto.etypeById(18);
      const key = await profile.stringToKey(password,
        kbytes.utf8(info.salt || ''), info.s2kparams || null);
      return { type: msgs.PA_TYPE.ENC_TIMESTAMP,
               value: msgs.encEncryptedData({ etype: 18,
                 cipher: await profile.encrypt(key,
                   kcrypto.KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP,
                   msgs.encPaEncTsEnc(at || new Date(), 0)) }) };
    };
    await realms.run(realms.DEFAULT_REALM, async function () {
      const made = ldap.createUser(WHO, { invent: false, attributes: {
        cn: 'Kim', givenName: 'Kim', sn: 'Kim',
        mail: 'krp-kim@example.test' } });
      note(made && made.ok, '0. a person', S(made && made.ok));
      const sub = helpers.userFor(WHO).sub;
      const rows = async function () {
        const found = await riskStore.listFailures(
          String(realms.currentId() || ''), { limit: 200, door: DOOR }, false);
        return found.rows;
      };
      config.setOverride('mail.transport', 'capture');
      const told = function () {
        return mail.list({ username: WHO }).filter(function (row) {
          return row.template === 'sign-in-refusals';
        });
      };

      // 1.
      const wrong = await ask([WHO], [await stamped([WHO], 'not it')]);
      let held = await rows();
      note(wrong.error && wrong.error.errorCode === 24 &&
           held.length === 1 && held[0].subject === sub && !!sub &&
           held[0].errorCode === 'STS-KRB-0016' && !held[0].nameHmac,
           '1. a wrong password is refused 24 and is one row about the ' +
           'person', S([wrong.error && wrong.error.errorCode, held]));

      // 2.
      await ask([WHO]);
      const right = await ask([WHO], [await stamped([WHO],
        String(principals.lookupUser([WHO], REALM).principal.password))]);
      const broken = await ask([WHO], [{ type: msgs.PA_TYPE.ENC_TIMESTAMP,
                                         value: Buffer.from([1, 2, 3]) }]);
      const stale = await ask([WHO], [await stamped([WHO],
        String(principals.lookupUser([WHO], REALM).principal.password),
        new Date(Date.now() - 20 * 60 * 1000))]);
      held = await rows();
      note(right.kind === 'AS-REP' && broken.error &&
           broken.error.errorCode === 24 && stale.error &&
           stale.error.errorCode === 37 && held.length === 1,
           '2. a bare request, the right password, malformed padata and a ' +
           'stale timestamp add no row',
           S([right.kind, right.error && right.error.eText,
              broken.error && broken.error.errorCode,
              stale.error && stale.error.errorCode, held.length]));

      // 3.
      const host = ['host', 'ws01.' + REALM.toLowerCase()];
      const machine = await ask(host, [await stamped(host, 'not it')]);
      held = await rows();
      note(machine.error && machine.error.errorCode === 24 &&
           machine.error.eText === wrong.error.eText && held.length === 1,
           '3. a computer account is refused in the same words and adds no ' +
           'row', S([machine.error && machine.error.eText, held.length]));

      // 4.
      const limit = Number(config.value('security.rateLimitPerIdentity'));
      const before = told().length;
      for (let i = held.length; i < limit - 1; i++) {
        await ask([WHO], [await stamped([WHO], 'not it ' + i)]);
      }
      const justUnder = told().length;
      await ask([WHO], [await stamped([WHO], 'not it at the limit')]);
      const atLimit = told().length;
      await ask([WHO], [await stamped([WHO], 'not it past the limit')]);
      note(before === 0 && justUnder === 0 && atLimit === 1 &&
           told().length === 1,
           '4. as many as the sign-in limit are one mail, and the next is ' +
           'no second', S([limit, before, justUnder, atLimit,
                           told().length]));

      // 5.
      const recorded = (await rows()).length;
      config.setOverride('risk.recordFailures', 'false');
      const off = await ask([WHO], [await stamped([WHO], 'not it, off')]);
      config.clearOverride('risk.recordFailures');
      note(off.error && off.error.errorCode === 24 &&
           off.error.eText === wrong.error.eText &&
           recorded === limit + 1 && (await rows()).length === recorded,
           '5. risk.recordFailures off records nothing and refuses the same',
           S([off.error && off.error.errorCode, recorded]));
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
  const out = path.join(os.tmpdir(), 'kerberos_refused_password-' +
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
  name: 'kerberos_refused_password',
  describe: 'a password refused at the KDC is recorded about the person, ' +
            'once per guess, and a run of them is mailed (ASVS 5.0.0 6.3.5)',
  run: async function (t) {
    log.debug("Entering run().");
    inAChild(t);
    log.debug("Leaving run().");
  }
};
