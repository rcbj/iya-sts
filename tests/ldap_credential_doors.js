// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ldap_credential_doors.js
//
// ---------------------------------------------------------------------------
// EVERY ATTRIBUTE THAT IS READ AS A CREDENTIAL, A TOKEN OR A PROOF HAS A DOOR,
// OR A REASON (2026-12-31): `CREDENTIAL_ATTRIBUTE_DOORS` in
// `ldap/ldap_server.js`, against the code rather than against itself.
//
// The candidates are three sets, and none of them is a list kept here:
//
//   A. the registered attributes (`models/directory/oid_register.json`) whose
//      NAME reads as a credential;
//   B. what the directory withholds as a secret (`SECRET_ATTRIBUTES`);
//   C. the attributes that a function handed to a credential reader's slot
//      reads, or a function that one calls.
//
// Each has a door, or a row in `REASONS` that says why a client may write it
// or what else refuses it. A new attribute has neither and fails; so does a
// row no candidate needs any more.
//
// And D: NO LOG STATEMENT NAMES A DN AS IT CAME. In a function that has a
// request, a statement above `debug` names one through
// `withoutCredentialValues()`, `shownDn()` or `shownBoundDn()`.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'ldap_credential_doors',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// A: what a name that reads as a credential holds.
const NAMES = new RegExp('pass|token|secret|key|credential|code|challenge|' +
  'factor|handle|proof|verif|attest|activation|certificate|binding|' +
  'fingerprint|otp|reset|session|link');

// C: the modules that check a credential, by the slot each is filled through.
const READERS = ['credentials', 'portal', 'mailChannel', 'personAssertions',
                 'certEnrollment', 'krb5PersonKeys', 'openpgpKeys',
                 'sshIssued', 'tokenEntries'];

// The attributes with no door, by the reason. A name, or the beginning of one
// followed by `*`: a policy's or an application's settings, which are many.
const REASONS = [
  ['the password rules answer it (STS-LDAP-0009, STS-LDAP-0010)',
   'userpassword pwdhistory'],
  ['the rotation of a service account maintains it (STS-SVCACCT-0030)',
   'stspreviouspassword stspreviouspasswordexpires stspasswordrotatedat'],
  ['the pseudonym refusal answers it (STS-LDAP-0076)',
   'stspseudonymverify*'],
  ['the directory maintains it (STS-LDAP-0076)', 'stsbacklinkversion'],
  ['a policy, which administrators write and which holds no credential',
   'stsauthn* stspasskey* stspostlogin* stspasswordpolicy ' +
   'stspasswordprecedence stssvcacct* stsmfarequired'],
  ['the configuration of an application or a partner, on its own entry: ' +
   'its administrator chooses it, a shared secret among them',
   'app* oauth* fed* gnap* saml* saml2* wstrust* scimclient* ssf* acme* ' +
   'est* scep* enroll* vc* did* xacmlpep* stscertificatehostname'],
  ['the configuration of where a secret is kept',
   'secretdest* stssecretdestination stssecretname'],
  ['a key of this service, which opens only under its key-encryption key',
   'stsoidfedkeys'],
  ['what this service presents to another, and nobody presents to it',
   'stsclaimprovidersecret stsclaimsourcetokens'],
  ['an administrator vouches for it, on the console as over LDAP',
   'stsmailverified stsidaverification'],
  ['an administrator binds a certificate or a card by it, and its own check ' +
   'answers a wrong one', 'stscertificatebinding stspivcarduuid'],
  ['a certificate or a key that is trusted, on an entry of the truststores',
   'ststrustanchor* ststruststore* stssignertrustanchor*'],
  ['the public facts of a certificate', 'x509*'],
  ['the identity a certificate, a DID or a SPIFFE ID gives a person, which ' +
   'an administrator writes', 'spiffe*'],
  ['a record of what was enrolled or issued, which authenticates nobody ' +
   'by itself',
   'stsdeviceandroidkey stsdeviceattestation stsdevicekeythumbprint ' +
   'stsdevicesession stssshusercertificate stshardwaretoken stsoathtoken ' +
   'stsyubiotptoken stsagentcredential stsagentplatformbinding'],
  ['a person\'s public OpenPGP key, for mail to them: it signs nobody in',
   'stsopenpgp*'],
  ['a person\'s own state, which no reader takes as a proof',
   'stsnotdelegated stsmayact stsdelegationsemantics ' +
   'stsdefaultdelegationsemantics stsrecoverypending stsaudsub ' +
   'stsbootstrapadministrator stsconsoleclaimedat']
];

function rowsOf(names) {
  log.debug('Entering rowsOf().');
  log.debug('Leaving rowsOf().');
  return names.split(' ').filter(Boolean);
}

function covers(row, name) {
  log.debug('Entering covers().');
  log.debug('Leaving covers().');
  return row.slice(-1) === '*' ? name.indexOf(row.slice(0, -1)) === 0
    : row === name;
}

// The end of the bracket that opens at `from`, reading past strings.
function closing(text, from) {
  log.debug('Entering closing().');
  let depth = 0;
  let quote = '';
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') {
        i++;
      } else if (c === quote) {
        quote = '';
      }
    } else if (c === '\'' || c === '"' || c === '`') {
      quote = c;
    } else if (c === '(' || c === '{') {
      depth++;
    } else if ((c === ')' || c === '}') && --depth === 0) {
      log.debug('Leaving closing().');
      return i + 1;
    }
  }
  log.debug('Leaving closing(). Never closed.');
  return text.length;
}

// What each reader's slot reads: the attributes named in what it is handed,
// and in the functions that names.
function readBySlots(source, registered) {
  log.debug('Entering readBySlots().');
  const bodies = {};
  source.replace(/^(?:async )?function (\w+)\([^]*?^}/gm,
    function (whole, name) {
      bodies[name] = whole;
      return whole;
    });
  const read = {};
  READERS.forEach(function (reader) {
    const at = source.search(
      new RegExp('^\\s*' + reader + '\\.setDirectory\\(', 'm'));
    if (at < 0) {
      return;
    }
    const open = source.indexOf('(', at);
    const handed = source.slice(open, closing(source, open));
    const names = new Set();
    const words = function (text) {
      return Array.from(new Set(text.match(/\b[A-Za-z]\w*\b/g) || []));
    };
    words(handed).forEach(function (word) {
      const own = Object.prototype.hasOwnProperty.call(bodies, word)
        ? words(bodies[word]) : [];
      [word].concat(own).forEach(function (one) {
        if (registered.has(one.toLowerCase())) {
          names.add(one.toLowerCase());
        }
      });
    });
    read[reader] = names;
  });
  log.debug('Leaving readBySlots().');
  return read;
}

// The log statements above `debug` that name a DN as it came, in every
// function that has a request.
function rawStatements(source) {
  log.debug('Entering rawStatements().');
  const found = [];
  let read = 0;
  source.split(/^(?=(?:async )?function |server\.|const |let |module)/m)
    .forEach(function (part) {
      const head = part.slice(0, part.indexOf('{') + 1).slice(0, 300);
      if (!/\breq\b/.test(head)) {
        return;
      }
      const statement = /log\.(?:info|warn|error)\(/g;
      let match = statement.exec(part);
      while (match) {
        read++;
        const from = match.index + match[0].length - 1;
        const text = part.slice(match.index, closing(part, from))
          .replace(/'(?:[^'\\]|\\.)*'/g, '\'\'')
          .replace(new RegExp('\\b(?:withoutCredentialValues|shownDn|' +
            'shownBoundDn|realmFor)\\((?:[^()]|\\([^()]*\\))*\\)', 'g'),
                   'shown')
          // Whether there is one is not what it is.
          .replace(/\((?:dn|boundDn) \?/g, '(');
        if (new RegExp('(?:^|[^.\\w])(?:dn|boundDn|base|target)\\b|' +
                       'boundDnOf\\(|\\.dn\\b').test(text)) {
          found.push(head.split('\n')[0] + ' ' +
                     text.replace(/\s+/g, ' ').slice(0, 160));
        }
        match = statement.exec(part);
      }
    });
  log.debug('Leaving rawStatements(). ' + read);
  return { read: read, found: found };
}

function run(t) {
  log.debug('Entering run().');
  const ldap = require('../ldap/ldap_server');
  const DirectorySecrets = require('../ldap/directory_secrets');
  // Comments out: a name in one reads nothing.
  const source = fs.readFileSync(path.join(ROOT, 'ldap', 'ldap_server.js'),
                                 'utf8').replace(/^\s*\/\/.*$/gm, '');
  const registered = Object.keys(JSON.parse(fs.readFileSync(
    path.join(ROOT, 'models', 'directory', 'oid_register.json'), 'utf8'))
    .attributes).map(function (name) {
    return name.toLowerCase();
  });
  const secrets = Array.from(DirectorySecrets.SECRET_ATTRIBUTES)
    .map(function (name) {
      return String(name).toLowerCase();
    });
  const read = readBySlots(source, new Set(registered.concat(secrets)));
  t.log.info('=== the attributes read as a credential ===');
  t.check(registered.length > 500 && secrets.length > 20,
          'the register and the secrets are read',
          registered.length + ', ' + secrets.length);
  t.check(!!read.credentials && read.credentials.size > 20 &&
          Object.keys(read).length >= 6,
          'and what the credential readers\' slots read',
          JSON.stringify(Object.keys(read)));

  const why = {};
  const candidate = function (name, from) {
    why[name] = (why[name] || []).concat(from);
  };
  registered.filter(function (name) {
    return NAMES.test(name);
  }).forEach(function (name) {
    candidate(name, 'its name');
  });
  secrets.forEach(function (name) {
    candidate(name, 'SECRET_ATTRIBUTES');
  });
  Object.keys(read).forEach(function (reader) {
    read[reader].forEach(function (name) {
      candidate(name, 'the slot of ' + reader);
    });
  });
  const rows = REASONS.reduce(function (all, one) {
    return all.concat(rowsOf(one[1]));
  }, []);
  const needed = new Set();
  Object.keys(why).sort().forEach(function (name) {
    const door = ldap.credentialAttributeDoor(name);
    const reasons = rows.filter(function (row) {
      return covers(row, name);
    });
    reasons.forEach(function (row) {
      if (!door) {
        needed.add(row);
      }
    });
    t.check(!!door || reasons.length > 0, name + ' has a door in ' +
            'CREDENTIAL_ATTRIBUTE_DOORS, or a reason here',
            'it is a candidate by ' + why[name].join(', '));
    // A whole name with both says two things of one attribute.
    t.check(!door || reasons.every(function (row) {
      return row.slice(-1) === '*';
    }), name + ' has not both');
  });
  t.log.info('=== and no reason that nothing needs ===');
  // A maintenance line has fewer attributes than the newest.
  const unknown = rows.filter(function (row) {
    return row.slice(-1) !== '*' && !needed.has(row) &&
      registered.indexOf(row) >= 0;
  });
  t.equal(unknown.join(', '), '', 'every reason is of a candidate');

  t.log.info('=== who and what a log line names ===');
  const statements = rawStatements(source);
  t.check(statements.read > 40, 'the log statements are read',
          String(statements.read));
  t.equal(statements.found.join('\n'), '',
          'none names a DN but as it may be shown');
  // And the shown form decides nothing: the owner rules are asked about who
  // is bound.
  const asked = source.match(/serviceAccountWriteRefusal\([^;]*?\)\)/g) || [];
  t.check(asked.length >= 2 && !asked.some(function (one) {
    return /shownBoundDn/.test(one);
  }), 'and no owner rule is asked with the form for a text',
          String(asked.length));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'ldap_credential_doors',
  describe: 'every attribute read as a credential has a door over LDAP or a ' +
            'reason, and no log line names a DN as it came',
  run: run
};
