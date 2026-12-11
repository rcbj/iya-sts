// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_client_certificate_evidence.js
//
// ===========================================================================
// THE EVIDENCE A FAPI 1.0 ADVANCED CLIENT CERTIFICATE LEAVES (#2615).
//
// The OpenID Foundation's `fapi1adv-mtls-cl` plan saw a relationship
// present a TLS client certificate that no logged issuance had made, and
// the writer was not found by reading the code. What #2615 added instead is
// evidence, and this file holds that the evidence is there:
//
//   * a row `issue()` makes records where it was made (`issuedIn`: realm,
//     relationship, caller) and its issuer;
//   * `writeClientCertificate()` logs what it wrote and what it replaced,
//     by serial, with the caller;
//   * a directory write of the attribute that is NOT that writer's is
//     named (`STS-LDAP-0305`), and the sanctioned one is not;
//   * `materialFor()` logs a presentation whose serial changed, once, and
//     names a row copied from another relationship (`STS-FED-0256`).
//
// IN A CHILD PROCESS, for `federation_fapi_client.js`'s reason: the stack
// is loaded whole, and the logger is the process's.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const log = require('bunyan').createLogger({
  name: 'federation_client_certificate_evidence',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.resolve(__dirname, '..');

// IN A CHILD PROCESS. Serialized with `toString()`, so it closes over
// nothing from this file. Code in a `node -e` child is exempt from the
// Entering/Leaving rule (root CLAUDE.md, *Code style*).
function childMain() {
  const ROOT_DIR = process.env.FCE_ROOT;
  const OUT = process.env.FCE_OUT;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
    return !!ok;
  }
  // THE FEDERATION REGISTER'S DIRECTORY SLOT, captured as it is filled.
  // `readFederation()` and `writeFederation()` are not exports of
  // `ldap_server.js`: they are the object that module hands
  // `federation.setDirectory()` at its require (rule 3e). Requiring
  // `federation.js` here first would move it in the require order, so the
  // module's exports are wrapped as they are first loaded instead, whoever
  // loads them, and the stack's own order is untouched.
  let fedDirectory = null;
  const Module = require('module');
  const load = Module._load;
  Module._load = function (request) {
    const out = load.apply(this, arguments);
    if (/(^|\/)federation\/federation(\.js)?$/.test(String(request)) &&
        out && typeof out.setDirectory === 'function' &&
        !out.setDirectory.fceWrapped) {
      const set = out.setDirectory;
      out.setDirectory = function (fns) {
        fedDirectory = fns || null;
        return set(fns);
      };
      out.setDirectory.fceWrapped = true;
    }
    return out;
  };
  const main = async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    Module._load = load;
    const realms = require(ROOT_DIR + '/common/realms');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const config = require(ROOT_DIR + '/common/config');
    const federation = require(ROOT_DIR + '/federation/federation');
    const Cert = require(ROOT_DIR +
                         '/federation/federation_client_certificate');
    // Every line at info and above, captured as it is written.
    const lines = [];
    helpers.log.addStream({ type: 'raw', level: 'info',
      stream: { write: function (rec) {
        lines.push(String(rec.msg || ''));
      } } });
    const since = function (mark, pattern) {
      return lines.slice(mark).filter(function (line) {
        return pattern.test(line);
      });
    };
    config.setOverride('federation.enabled', 'true');
    const stamp = String(Date.now()).slice(-6);
    const base = 'https://op.example/';
    const make = function (id) {
      const results = [federation.create({ fedId: id,
        fedRole: 'service-provider', fedProtocol: 'oidc', fedPeer: base })];
      const all = { fedClientId: 'fce-client', fedSsoUrl: base + 'authorize',
        fedTokenUrl: base + 'token', fedJwksUri: base + 'jwks',
        fedScope: 'openid', fedFapi: '1-advanced' };
      Object.keys(all).forEach(function (field) {
        results.push(federation.update(id, { field: field,
                                             value: all[field] }));
      });
      return results.every(function (one) {
        return one && one.ok;
      }) ? id : JSON.stringify(results.filter(function (one) {
        return !one || !one.ok;
      }));
    };
    const A = make('fce-a-' + stamp);
    const B = make('fce-b-' + stamp);
    note(A === 'fce-a-' + stamp && B === 'fce-b-' + stamp,
         'two 1-advanced relationships are made', A + ' ' + B);

    // --- 1. issue() records where the row was made -----------------------
    let mark = lines.length;
    const madeA = await Cert.issue(A, 'issued by the #2615 test',
                                   'the #2615 test');
    const rowA = (madeA && madeA.row) || {};
    const at = rowA.issuedIn || {};
    // The default realm's id is `default` (`realms.currentId()`), which is
    // what the row names and what materialFor() compares it with.
    note(madeA && madeA.ok &&
         at.realm === String(realms.currentId() || '') &&
         at.relationship === A &&
         at.caller === 'the #2615 test' && typeof at.pid === 'number' &&
         /^\d{4}-/.test(String(at.at)) && String(rowA.issuer).length > 0,
         '1. the row issue() makes records its realm, relationship, caller ' +
         'and issuer', JSON.stringify(madeA && madeA.ok ? {
           issuedIn: at, issuer: rowA.issuer } : madeA));
    const written = since(mark, /fedClientCertificate written by the #2615/);
    note(written.length === 1 &&
         written[0].indexOf('serial ' + rowA.serialHex) !== -1 &&
         written[0].indexOf('It replaces: none') !== -1 &&
         / Called from /.test(written[0]),
         '2. writeClientCertificate() logs the serial it wrote, what it ' +
         'replaced and who called', JSON.stringify(written));
    note(since(mark, /STS-LDAP-0305/).length === 0,
         '3. the one writer\'s write is not named as another writer',
         JSON.stringify(since(mark, /STS-LDAP-0305/)));

    // --- 2. a presentation is logged when its serial changes -------------
    mark = lines.length;
    const firstA = await Cert.materialFor(federation.get(A));
    const secondA = await Cert.materialFor(federation.get(A));
    const presented = since(mark, /presents its TLS client certificate/);
    note(firstA.ok && secondA.ok && presented.length === 1 &&
         presented[0].indexOf('serial ' + rowA.serialHex) !== -1 &&
         presented[0].indexOf('first presentation') !== -1,
         '4. the first presentation is logged by serial, the same one ' +
         'again is not', JSON.stringify(presented));

    // --- 3. a write of the attribute by anybody else is named ------------
    const madeB = await Cert.issue(B, 'issued by the #2615 test',
                                   'the #2615 test');
    mark = lines.length;
    const recordA = federation.get(A);
    // B's row copied onto A, through the directory and not through the
    // one writer: what the plan's failure looked like from outside.
    note(!!fedDirectory, 'the federation register\'s directory slot was ' +
         'captured as it was filled');
    const attrs = fedDirectory.readFederation(A) || {};
    const copy = {};
    Object.keys(attrs.attributes || {}).forEach(function (name) {
      if (name.toLowerCase() !== 'entrydn') {
        copy[name] = attrs.attributes[name];
      }
    });
    const certName = Object.keys(copy).filter(function (name) {
      return name.toLowerCase() === 'fedclientcertificate';
    })[0] || 'fedClientCertificate';
    copy[certName] = [JSON.stringify(madeB.row)];
    const wrote = fedDirectory.writeFederation(A, copy);
    const named = since(mark, /STS-LDAP-0305/);
    note(recordA && wrote && named.length === 1 &&
         named[0].indexOf('serial ' + rowA.serialHex) !== -1 &&
         named[0].indexOf('serial ' + madeB.row.serialHex) !== -1 &&
         / Written from /.test(named[0]),
         '5. a write of fedClientCertificate that is not the one writer\'s ' +
         'is STS-LDAP-0305, naming both serials and the frames',
         JSON.stringify(named) + ' keys=' + Object.keys(attrs).join(','));

    // --- 4. presenting the copy names it as a copy ------------------------
    mark = lines.length;
    const thirdA = await Cert.materialFor(federation.get(A));
    const copied = since(mark, /STS-FED-0256/);
    note(thirdA.ok && copied.length === 1 &&
         copied[0].indexOf('serial ' + madeB.row.serialHex) !== -1 &&
         copied[0].indexOf('presented serial ' + rowA.serialHex) !== -1,
         '6. presenting a row issued for another relationship is ' +
         'STS-FED-0256, with the serial presented before',
         JSON.stringify(since(mark, /presents its TLS/)));
    federation.remove(A);
    federation.remove(B);
  };
  main().catch(function (e) {
    note(false, 'the test itself threw', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'federation-cert-evidence-' +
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
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', FCE_ROOT: ROOT,
                                  FCE_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'federation_client_certificate_evidence',
  describe: 'A FAPI 1.0 Advanced relationship\'s client certificate (#2615): ' +
            'every write and changed presentation logged by serial, a ' +
            'write by another writer STS-LDAP-0305, a copied row ' +
            'STS-FED-0256',
  run: run
};
