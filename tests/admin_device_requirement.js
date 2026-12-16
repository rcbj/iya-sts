// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_device_requirement.js
//
// ===========================================================================
// #2179 (ASVS 5.0.0 8.4.2), in process: the administrative surface requires
// a compliant registered device in product, a setting turns it off, and it
// cannot lock a realm out.
//
// In a child process, because it loads the whole protocol stack and writes
// real people, devices and a roster, none of which outlives it.
//
//   A. THE SWITCH: `devices.requireCompliantDeviceForAdmin=auto` is off in
//      development and on in product (`mode.requiresCompliantDevice-
//      ForAdmin()`); `on` and `off` force it.
//   B. THE FACT: a person's token to the console, or one carrying an admin:*
//      scope, is the administrative surface; a session, an authorization
//      code and an application's (client credentials) token are not.
//   C. OFF, AND DEVELOPMENT: nothing changes — a console token with no
//      device is issued and the requirement bag has no `compliant-admin`.
//   D. IN FORCE, NOT ARMED (the no-lockout path): every administrator is
//      admitted with no device; a person off the roster, a non-compliant
//      device and a preview never arm it; a console administrator issued a
//      console token from their own compliant device ARMS it.
//   E. ARMED: no device, a non-compliant one and somebody else's (either
//      way round) are refused with the device obligation `admin-not-compliant`, the new
//      sentence and STS-DEVICE-0054 on the audit row; the administrator's
//      own compliant device is admitted; a person's admin:write token
//      through another client is refused; programs (client credentials)
//      and the session are not asked.
//   F. A LATCH: removing the device does not disarm; the setting off
//      admits again and on again is still armed; development (`auto`)
//      admits whatever the latch says.
//   G. A TRUST REALM (#2236 F): the roster asked is the realm's own — a
//      member of it arms the realm, a person of the same name on the
//      default realm's roster does not, and the default realm stays
//      unarmed.
//   H. THE AUTO-ARM WINDOW (ASVS 5.0.0 8.4.2), on a clock this file sets:
//      0 (the default) changes nothing; above 0 the first console
//      administrator admitted starts it, the API and the console show the
//      time left, a second before the deadline nothing is armed, at it the
//      realm arms at read time, audited once as the system; set back to 0
//      nothing arms, shortened it arms at once, and the switch off is the
//      way back in.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'admin_device_requirement',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.resolve(__dirname, '..');

function childMain() {
  const ROOT = process.env.ADR_ROOT;
  const OUT = process.env.ADR_OUT;
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
    return !!ok;
  }
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const devices = require(ROOT + '/common/devices');
    const recognition = require(ROOT + '/common/device_recognition');
    const gate = require(ROOT + '/common/issuance_gate');
    const audit = require(ROOT + '/common/audit');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const requirement = require(ROOT + '/common/admin_device_requirement');
    const mode = require(ROOT + '/common/mode');
    const stsCrypto = require(ROOT + '/common/crypto');
    const SETTING = 'devices.requireCompliantDeviceForAdmin';
    const CONSOLE = 'sts-admin-console';
    const RUN = nodeCrypto.randomBytes(3).toString('hex');
    // THE DEFAULT REALM of this throwaway child for A-F, and a trust realm
    // of its own for G (#2236 F): the roster is asked of the realm being
    // armed, which the default realm alone could not show. Nothing outlives
    // the child.
    await realms.run(realms.DEFAULT_REALM, async function () {
      const ADMIN = 'adr-admin-' + RUN;
      const OTHER = 'adr-other-' + RUN;
      const PLAIN = 'adr-plain-' + RUN;
      [ADMIN, OTHER, PLAIN].forEach(function (name) {
        ldap.createUser(name, { invent: false, attributes: {} });
      });
      const granted = [ADMIN, OTHER].map(function (name) {
        return rbac.grant(name, 'write', { via: 'test', actor: 'adr' });
      });
      note(granted.every(function (one) {
        return one && one.ok !== false;
      }), 'precondition: two console administrators on the roster',
           JSON.stringify(granted));
      const pub = function () {
        return nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
          .publicKey.export({ format: 'jwk' });
      };
      const adminJwk = pub();
      const plainJwk = pub();
      const laptop = devices.create({ owner: ADMIN, label: 'adr laptop',
        keys: [{ kind: 'jwk', value: adminJwk }] }, 'adr');
      const otherDevice = devices.create({ owner: OTHER, label: 'adr other',
        keys: [{ kind: 'jwk', value: pub() }] }, 'adr');
      const plainDevice = devices.create({ owner: PLAIN, label: 'adr plain',
        keys: [{ kind: 'jwk', value: plainJwk }] }, 'adr');
      note(laptop.ok && otherDevice.ok && plainDevice.ok,
           'precondition: three people\'s devices',
           JSON.stringify([laptop.errors, otherDevice.errors,
                           plainDevice.errors]));
      const id = laptop.device.id;
      const factOf = function (jwk, subject) {
        return recognition.recognize({
          dpopJkt: stsCrypto.jwkThumbprint(jwk), subject: subject });
      };
      const adminsFact = function () {
        return factOf(adminJwk, ADMIN);
      };
      // The administrator presenting SOMEBODY ELSE'S device: E1b.
      const othersFact = function () {
        return recognition.recognize({
          dpopJkt: otherDevice.device.keys[0].thumbprint, subject: ADMIN });
      };
      // The console's token request, as `oauth2.ts`'s checkIssuance() asks.
      const ask = function (who, fact, extra) {
        return gate.check(Object.assign({
          application: CONSOLE, kind: gate.ISSUANCE.ACCESS_TOKEN,
          subject: { kind: 'user', name: who, authenticated: true },
          scopes: ['openid', 'admin:read', 'admin:write'],
          client: CONSOLE, grantType: 'authorization_code',
          claims: null, risk: null, device: fact }, extra || {}));
      };
      const refusalOf = function (answer) {
        return answer && answer.device ? answer.device.refusal : '';
      };
      const codesSince = function (since) {
        return audit.list().filter(function (row) {
          return Number(row.at) >= since &&
                 row.errorCode === 'STS-DEVICE-0054';
        }).length;
      };

      // --- A. the switch --------------------------------------------------
      const auto = String(config.value(SETTING));
      const devInForce = requirement.inForce();
      config.setOverride('global.mode', 'product');
      const productInForce = requirement.inForce();
      const predicate = mode.requiresCompliantDeviceForAdmin();
      config.setOverride(SETTING, 'off');
      const productOff = requirement.inForce();
      config.clearOverride('global.mode');
      config.setOverride(SETTING, 'on');
      const devOn = requirement.inForce();
      config.clearOverride(SETTING);
      note(auto === 'auto' && devInForce === false &&
           productInForce === true && predicate === true &&
           productOff === false && devOn === true,
           'A1. auto is off in development and on in product; off and on ' +
           'force it either way',
           JSON.stringify([auto, devInForce, productInForce, predicate,
                           productOff, devOn]));

      // --- B. the fact ----------------------------------------------------
      const person = { kind: 'user', name: ADMIN, authenticated: true };
      const surface = function (extra) {
        return requirement.isAdminSurface(Object.assign({
          application: CONSOLE, kind: gate.ISSUANCE.ACCESS_TOKEN,
          subject: person, scopes: [] }, extra));
      };
      note(surface({}) &&
           surface({ kind: gate.ISSUANCE.REFRESH_TOKEN }) &&
           surface({ application: 'adr-cli', scopes: ['admin:write'] }) &&
           !surface({ application: 'adr-cli', scopes: ['openid'] }) &&
           !surface({ kind: gate.ISSUANCE.SESSION }) &&
           !surface({ kind: gate.ISSUANCE.AUTHORIZATION_CODE }) &&
           !surface({ subject: { kind: 'application', name: 'adr-cli' },
                      application: 'adr-cli', scopes: ['admin:write'] }),
           'B1. a person\'s console token or admin:* token is the ' +
           'administrative surface; a session, a code and a program\'s ' +
           'token are not');

      // --- C. off, and development ------------------------------------------
      const devNone = ask(ADMIN, null);
      note(devNone.allowed &&
           gate.deviceRequirementOf().indexOf('compliant-admin') < 0,
           'C1. in development (auto), a console token with no device is ' +
           'issued and the bag has no compliant-admin', devNone.why);
      config.setOverride(SETTING, 'off');
      const offNone = ask(ADMIN, null);
      config.clearOverride(SETTING);
      note(offNone.allowed && !requirement.armedRow(),
           'C2. with the setting off, nothing changes and nothing is armed',
           offNone.why);

      // --- D. in force, not armed: the no-lockout path ---------------------
      config.setOverride(SETTING, 'on');
      const pendingNone = ask(ADMIN, null);
      note(pendingNone.allowed && !requirement.armedRow() &&
           gate.deviceRequirementOf().indexOf('compliant-admin') < 0,
           'D1. in force but not armed, an administrator with no device ' +
           'is admitted: a realm with no compliant device is not locked out',
           pendingNone.why);
      devices.setCompliance(plainDevice.device.id, 'compliant', 'admin',
                            'adr');
      const notAnAdmin = ask(PLAIN, factOf(plainJwk, PLAIN));
      note(notAnAdmin.allowed && !requirement.armedRow(),
           'D2. a person off the console roster, on their own compliant ' +
           'device, does not arm it', notAnAdmin.why);
      devices.setCompliance(id, 'not-compliant', 'admin', 'adr');
      const nonCompliant = ask(ADMIN, adminsFact());
      note(nonCompliant.allowed && !requirement.armedRow(),
           'D3. an administrator on a non-compliant device is admitted and ' +
           'does not arm it', nonCompliant.why);
      devices.setCompliance(id, 'compliant', 'admin', 'adr');
      const previewed = ask(ADMIN, adminsFact(), { preview: true });
      note(previewed.allowed && !requirement.armedRow(),
           'D4. a preview never arms it', previewed.why);
      const session = ask(ADMIN, adminsFact(),
                          { kind: gate.ISSUANCE.SESSION });
      note(session.allowed && !requirement.armedRow(),
           'D5. a session is not the administrative surface and does not ' +
           'arm it', session.why);
      const arming = ask(ADMIN, adminsFact());
      const armed = requirement.armedRow();
      note(arming.allowed && !!armed && Number(armed.at) > 0 &&
           Object.keys(armed).join(',') === 'at' &&
           requirement.view().armed === true &&
           gate.deviceRequirementOf().indexOf('compliant-admin') >= 0,
           'D6. a console administrator issued a console token from their ' +
           'own compliant device ARMS the realm; the row holds only when',
           JSON.stringify([arming.why, armed, requirement.view()]));

      // --- E. armed --------------------------------------------------------
      const since = Date.now() - 1;
      const eNone = ask(OTHER, null);
      // An administrator with another person's COMPLIANT device (#2744: the
      // helper was written and this case never asked). Compliance is the
      // device's; whose it is is the person's, and only the second can
      // refuse it here.
      devices.setCompliance(otherDevice.device.id, 'compliant', 'admin',
                            'adr');
      const eAdminWithOthers = ask(ADMIN, othersFact());
      note(!eAdminWithOthers.allowed &&
           refusalOf(eAdminWithOthers) === 'admin-not-compliant',
           'E1b. armed: an administrator presenting another person\'s ' +
           'compliant device is refused on the administrative device rule',
           eAdminWithOthers.why);
      devices.setCompliance(otherDevice.device.id, 'not-compliant', 'admin',
                            'adr');
      const eNc = ask(OTHER, recognition.recognize({
        dpopJkt: otherDevice.device.keys[0].thumbprint, subject: OTHER }));
      const eSomebodyElses = ask(OTHER, adminsFact());
      note(!eNone.allowed && refusalOf(eNone) === 'admin-not-compliant' &&
           !eNc.allowed && refusalOf(eNc) === 'admin-not-compliant' &&
           !eSomebodyElses.allowed &&
           refusalOf(eSomebodyElses) === 'admin-not-compliant',
           'E1. armed: no device, a non-compliant one and somebody else\'s ' +
           'compliant one are refused on the administrative device rule',
           JSON.stringify([eNone.why, eNc.why, eSomebodyElses.why]));
      note(String(eNone.why).indexOf('The admin console requires a ' +
                                     'compliant registered device.') === 0,
           'E2. the person is told the console needs a compliant ' +
           'registered device, and how to get one', String(eNone.why));
      note(codesSince(since) >= 3,
           'E3. each refusal is recorded STS-DEVICE-0054 on the audit row',
           codesSince(since));
      const eOwn = ask(ADMIN, adminsFact());
      const eRefresh = ask(ADMIN, adminsFact(),
                           { kind: gate.ISSUANCE.REFRESH_TOKEN });
      note(eOwn.allowed && eRefresh.allowed,
           'E4. the administrator\'s own compliant device is admitted, and ' +
           'its refresh', JSON.stringify([eOwn.why, eRefresh.why]));
      const viaCli = ask(OTHER, null, { application: 'adr-cli',
                                        client: 'adr-cli',
                                        scopes: ['admin:write'] });
      note(!viaCli.allowed && refusalOf(viaCli) === 'admin-not-compliant',
           'E5. a person\'s admin:write token through another client is ' +
           'refused too: /admin-api with a person\'s token', viaCli.why);
      const program = gate.check({
        application: 'sts-api-client', kind: gate.ISSUANCE.ACCESS_TOKEN,
        subject: { kind: 'application', name: 'sts-api-client',
                   authenticated: true },
        scopes: ['admin:read', 'admin:write'], client: 'sts-api-client',
        grantType: 'client_credentials', claims: null, risk: null,
        device: null });
      note(program.allowed || refusalOf(program) !== 'admin-not-compliant',
           'E6. a program (client credentials) is never asked about the ' +
           'administrator\'s device', JSON.stringify([program.allowed,
                                                     program.why]));
      const eSession = ask(OTHER, null, { kind: gate.ISSUANCE.SESSION });
      note(eSession.allowed,
           'E7. the sign-in session itself is not refused: the token ' +
           'endpoint is where the device is asked', eSession.why);
      config.setOverride('devices.compliantDeviceAttested', true);
      const selfAsserted = ask(ADMIN, adminsFact());
      config.clearOverride('devices.compliantDeviceAttested');
      note(!selfAsserted.allowed &&
           refusalOf(selfAsserted) === 'admin-not-compliant',
           'E8. with devices.compliantDeviceAttested on, a self-asserted ' +
           'compliant device is refused', selfAsserted.why);

      // --- F. a latch -------------------------------------------------------
      devices.remove(id, undefined, 'adr');
      const afterRemove = ask(ADMIN, null);
      note(!!requirement.armedRow() && !afterRemove.allowed,
           'F1. removing the administrator\'s device (as the portal lets a ' +
           'person do) does not disarm the realm', afterRemove.why);
      config.setOverride(SETTING, 'off');
      const offAgain = ask(ADMIN, null);
      config.setOverride(SETTING, 'on');
      const onAgain = ask(ADMIN, null);
      note(offAgain.allowed && !onAgain.allowed,
           'F2. the setting off admits again (the program\'s way back in), ' +
           'and on again is still armed',
           JSON.stringify([offAgain.why, onAgain.why]));
      config.clearOverride(SETTING);
      const devArmed = ask(ADMIN, null);
      note(devArmed.allowed,
           'F3. development (auto) admits whatever the latch says',
           devArmed.why);
      requirement.forgetForTests();

      // --- G. a trust realm (#2236 F) ---------------------------------------
      // The roster asked is THE REALM'S OWN. Until #2236 the default
      // realm's was asked whatever realm was ambient, so a trust realm never
      // armed (sts_admin_device_requirement.js, in every mode) and a person
      // of the same name on the default realm's roster would have armed it.
      const TRUST = 'adr' + RUN;
      const made = realms.create({ id: TRUST, name: 'adr ' + RUN });
      note(made.ok, 'precondition: a trust realm',
           JSON.stringify(made.errors || []));
      if (made.ok) {
        try {
          await realms.run(made.realm, async function () {
            const RADMIN = 'adr-radmin-' + RUN;
            // ADMIN's NAME, on the default realm's roster and not this one's.
            const TWIN = ADMIN;
            [RADMIN, TWIN].forEach(function (name) {
              ldap.createUser(name, { invent: false, attributes: {} });
            });
            const realmGrant = rbac.grant(RADMIN, 'write',
              { via: 'test', actor: 'adr', realm: TRUST });
            const radminJwk = pub();
            const twinJwk = pub();
            const own = devices.create({ owner: RADMIN, label: 'adr realm',
              keys: [{ kind: 'jwk', value: radminJwk }] }, 'adr');
            const twins = devices.create({ owner: TWIN, label: 'adr twin',
              keys: [{ kind: 'jwk', value: twinJwk }] }, 'adr');
            note(realmGrant && realmGrant.ok !== false && own.ok && twins.ok,
                 'precondition: the trust realm\'s administrator on its own ' +
                 'roster, and both people\'s devices',
                 JSON.stringify([realmGrant, own.errors, twins.errors]));
            devices.setCompliance(own.device.id, 'compliant', 'admin', 'adr');
            devices.setCompliance(twins.device.id, 'compliant', 'admin',
                                  'adr');
            config.setOverride(SETTING, 'on');
            const twin = ask(TWIN, factOf(twinJwk, TWIN));
            note(twin.allowed && !requirement.armedRow(),
                 'G1. a person on the DEFAULT realm\'s roster and not the ' +
                 'trust realm\'s does not arm the trust realm from their ' +
                 'own compliant device', twin.why);
            const realmArming = ask(RADMIN, factOf(radminJwk, RADMIN));
            note(realmArming.allowed && !!requirement.armedRow(),
                 'G2. a member of the trust realm\'s OWN roster, on their ' +
                 'own compliant device, arms the trust realm',
                 JSON.stringify([realmArming.why, requirement.view()]));
            config.clearOverride(SETTING);
            requirement.forgetForTests();
          });
        } finally {
          realms.remove(TRUST);
        }
      }
      note(!requirement.armedRow(),
           'G3. arming the trust realm left the default realm unarmed');

      // --- H. the auto-arm window (ASVS 5.0.0 8.4.2) ------------------------
      // Off by default; above 0 the first console administrator admitted
      // starts it, and it is evaluated at READ time against a clock this
      // file sets, so days pass in no time.
      const WINDOW = requirement.WINDOW_SETTING;
      const DAY = 24 * 60 * 60 * 1000;
      let clock = Date.parse('2026-12-01T00:00:00Z');
      requirement.setClockForTests(function () {
        return clock;
      });
      const armings = function () {
        return audit.list().filter(function (row) {
          return row.action === 'device.admin-requirement-armed';
        });
      };
      try {
        config.setOverride(SETTING, 'on');
        requirement.forgetForTests();
        const zero = ask(ADMIN, null);
        clock += 400 * DAY;
        const zeroLater = ask(OTHER, null);
        note(Number(config.value(WINDOW)) === 0 && zero.allowed &&
             zeroLater.allowed && !requirement.windowRow() &&
             !requirement.armedRow() &&
             requirement.view().armAfterDays === 0 &&
             requirement.view().armsAt === '',
             'H1. the window is 0 by default: an administrator admitted ' +
             'starts nothing, and a year on nothing has armed',
             JSON.stringify(requirement.view()));

        config.setOverride(WINDOW, 3);
        const start = clock;
        const plainFirst = ask(PLAIN, factOf(plainJwk, PLAIN));
        const notStarted = requirement.view();
        const adminFirst = ask(ADMIN, null);
        const started = requirement.view();
        note(plainFirst.allowed && notStarted.windowStartedAt === '' &&
             notStarted.armsAt === '' && adminFirst.allowed &&
             !!requirement.windowRow() &&
             Number(requirement.windowRow().at) === start &&
             Object.keys(requirement.windowRow()).join(',') === 'at' &&
             !started.armed &&
             started.armsAt === new Date(start + 3 * DAY).toISOString() &&
             started.armsInSeconds === 3 * 86400 &&
             started.windowSetting === WINDOW,
             'H2. at 3 days, a person off the roster starts nothing; the ' +
             'first console administrator admitted (with no device) starts ' +
             'the window, the row holds only when, and the view says when ' +
             'it arms and the time left', JSON.stringify(started));
        // THE CONSOLE AND THE API SAY THE SAME (rule 7): the operation's
        // answer carries the countdown, and Directory -> Devices draws it
        // as a warning from that answer.
        const drawer = require(ROOT + '/tests/tools/console_page.js')
          .consolePage(ROOT);
        clock = start + DAY + 2 * 60 * 60 * 1000;
        const drawn = await drawer.draw('/admin/device-registration', {});
        const answered = drawn.json && drawn.json.decisions &&
          drawn.json.decisions.adminDevice || {};
        const html = String(drawn.html || '');
        note(drawn.status === HttpStatus.OK && answered.armAfterDays === 3 &&
             answered.armsAt === started.armsAt &&
             answered.armsInSeconds === 2 * 86400 - 2 * 3600 &&
             html.indexOf('Arms by itself on ' + started.armsAt) >= 0 &&
             html.indexOf('in 1 day and 22 hours') >= 0 &&
             html.indexOf(WINDOW + ' = 3') >= 0,
             'H2a. GET /admin-api/device-registration answers the ' +
             'countdown, and Directory > Devices draws it as a warning ' +
             'with the time left', JSON.stringify(answered) + ' ' +
             html.slice(Math.max(0, html.indexOf('Arms by') - 100),
                        html.indexOf('Arms by') + 300));

        clock = start + 3 * DAY - 1000;
        const before = armings().length;
        const almost = ask(OTHER, null);
        note(almost.allowed && !requirement.armedRow() &&
             requirement.view().armsInSeconds === 1 &&
             armings().length === before,
             'H3. a second before the deadline, every administrator is ' +
             'still admitted and nothing is armed', almost.why);

        clock = start + 3 * DAY;
        const due = ask(OTHER, null);
        const rows = armings();
        // The audit list's order is not this file's to assume: the row is
        // found by its actor, and it is the only one the system wrote.
        const bySystem = rows.filter(function (one) {
          return one.actor === 'system';
        });
        const row = bySystem.length === 1 ? bySystem[0] : null;
        note(!due.allowed && refusalOf(due) === 'admin-not-compliant' &&
             !!requirement.armedRow() &&
             Number(requirement.armedRow().at) === clock &&
             rows.length === before + 1 && row && row.actor === 'system' &&
             requirement.view().armed === true &&
             requirement.view().armsAt === '',
             'H4. at the deadline the realm ARMS at read time, whether or ' +
             'not anybody proved a device: the next administrator with no ' +
             'compliant device is refused, and the arming is audited once, ' +
             'as the system', JSON.stringify([due.why, row,
                                              requirement.view()]));
        ask(OTHER, null);
        note(armings().length === before + 1,
             'H5. it arms once: a later read writes no second row');

        requirement.forgetForTests();
        const restart = clock;
        ask(ADMIN, null);
        config.setOverride(WINDOW, 0);
        clock = restart + 10 * DAY;
        const stopped = ask(OTHER, null);
        note(stopped.allowed && !requirement.armedRow() &&
             requirement.view().armsAt === '',
             'H6. the window set back to 0 before its deadline: nothing ' +
             'arms', stopped.why);
        config.setOverride(WINDOW, 30);
        const longer = ask(OTHER, null);
        config.setOverride(WINDOW, 7);
        const shorter = ask(OTHER, null);
        note(longer.allowed && !shorter.allowed &&
             refusalOf(shorter) === 'admin-not-compliant',
             'H7. the clock kept its start: 30 days from it is not due, ' +
             'and shortened to 7 (ten days gone) it arms at once',
             JSON.stringify([longer.why, shorter.why]));
        config.setOverride(SETTING, 'off');
        const offArmed = ask(OTHER, null);
        note(offArmed.allowed,
             'H8. the way back in: the switch off (the management ' +
             'credential\'s act) admits again', offArmed.why);
      } finally {
        requirement.setClockForTests(null);
        config.clearOverride(WINDOW);
        config.clearOverride(SETTING);
        requirement.forgetForTests();
      }
    });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (error) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: String((error && error.stack) || error) });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'admin-device-requirement-' +
                        process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', ADR_ROOT: ROOT,
                                  ADR_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!findings) {
    t.check(false, 'the child process reported its findings',
            String(result.stderr || result.error || '').slice(-2000));
    log.debug("Leaving run(). No findings.");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'admin_device_requirement',
  describe: '#2179: the administrative surface (the console, a person\'s ' +
            'admin:* token) requires a compliant registered device in ' +
            'product (devices.requireCompliantDeviceForAdmin=auto), armed ' +
            'on first proof so a realm is never locked out, a latch the ' +
            'portal cannot reopen, programs and development unaffected',
  run: run
};
