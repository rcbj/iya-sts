// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/file_import_limits.js
//
// ===========================================================================
// THE FILE IMPORTS THAT HAD NO BOUND BUT THE REQUEST BODY'S (#2403, ASVS
// 5.0.0 5.1.1, 5.2.1). Each is refused before it is parsed, with its own
// code, and a file at the bound is not refused for its size:
//
//   1. a person LDIF import over 1 MiB (STS-LDAP-0229);
//   2. a remote PEP's PKCS #10 request over 32768 characters
//      (STS-XACML-0354);
//   3. a remote PEP's reverse-proxy JSON over 1 MiB (STS-XACML-0355);
//   4. the two PIV PEM-list settings over 262144 characters (the setting
//      row's maxLength).
// ===========================================================================

const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');

async function run(t) {
  const log = require('bunyan').createLogger({ name: 'file_import_limits',
    level: process.env.LOG_LEVEL || 'fatal' });
  log.debug("Entering run().");
  const errorCodes = require(ROOT + '/common/error_codes');
  const config = require(ROOT + '/common/config');

  // 1. The person LDIF, through an instance with no directory at all: the
  // size is asked first, so the refusal is the size's.
  const personLdif = require(ROOT + '/ldap/person_ldif');
  const ldif = new personLdif.PersonLdif(Object.assign(
    personLdif.PersonLdif.defaultDeps ? personLdif.PersonLdif.defaultDeps()
      : {}, { log: log, directory: function () { return null; } }));
  const big = ldif.importPerson('dn: uid=x,ou=users,dc=example,dc=com\n' +
                                'description: ' + 'a'.repeat(1048576));
  t.equal(errorCodes.codeOf(big), 'STS-LDAP-0229',
          '1: a person LDIF over 1 MiB is refused by its size');
  const small = ldif.importPerson('dn: uid=x,ou=users,dc=example,dc=com\n');
  t.equal(errorCodes.codeOf(small) !== 'STS-LDAP-0229', true,
          '1: a small one is not (it meets the next rule)');

  // 2. The remote PEP's certificate request.
  const PepCredential = require(ROOT + '/xacml/xacml_pep_credential');
  const credential = new PepCredential({ log: log, errorCodes: errorCodes,
    audit: { audit: function () { return null; } } });
  const longCsr = await credential.issue({ name: 'pep-1',
    csr: '-----BEGIN CERTIFICATE REQUEST-----\n' + 'A'.repeat(33000) });
  t.equal(errorCodes.codeOf(longCsr), 'STS-XACML-0354',
          '2: a certificate request over 32768 characters is refused');
  const noName = await credential.issue({ csr: 'short' });
  t.equal(errorCodes.codeOf(noName), 'STS-XACML-0298',
          '2: a short one goes on to the next rule');

  // 3. The reverse-proxy configuration.
  const proxy = require(ROOT + '/xacml/xacml_pep_proxy');
  const longJson = proxy.validate('{"routes":[],"x":"' +
                                  'a'.repeat(1048576) + '"}');
  t.check(longJson && longJson.ok === false &&
          longJson.code === 'STS-XACML-0355',
          '3: a configuration over 1 MiB is refused before it is parsed',
          JSON.stringify(longJson).slice(0, 200));
  const notJson = proxy.validate('{');
  t.check(notJson && notJson.code === 'STS-XACML-0184',
          '3: a short one is parsed (and refused as not JSON)');

  // 4. The PIV settings.
  for (const key of ['piv.attestationAnchors', 'piv.externalIssuers']) {
    const refused = config.setOverride(key, 'x'.repeat(262145));
    t.check(!(refused && refused.ok), '4: ' + key + ' over 262144 ' +
            'characters is refused', JSON.stringify(refused).slice(0, 200));
    config.clearOverride(key);
  }
  // A file over 1 MiB in BYTES, under it in characters.
  const wide = ldif.importPerson('dn: uid=x,ou=users,dc=example,dc=com\n' +
                                 'description: ' + '\u00e9'.repeat(600000));
  t.equal(errorCodes.codeOf(wide), 'STS-LDAP-0229',
          '1: the LDIF bound counts bytes, not characters');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'file_import_limits',
  describe: 'file imports with no bound of their own are refused over one ' +
            '(#2403)',
  run: run
};
