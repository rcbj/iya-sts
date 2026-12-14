// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: portal_key_algorithm_labels.js
// ===========================================================================
// THE PORTAL'S SIGNING-KEY ALGORITHM CHOICE IS LABELLED IN EVERY LANGUAGE
// (#2713).
//
// #2694 gave `/portal/signing-key`'s two key-pair forms a key-algorithm
// select, and it drew the bare ids (`ml-dsa-65`,
// `mldsa65-ecdsa-p384-sha512`). `GET /account-api/signing-key` now sends each
// profile's `keyAlgChoices` — `{ id, name, family }`, the name the registry's
// label and the family a language-free token — and `defaultKeyAlg`, the
// algorithm the empty choice is issued with; the page words the family from
// its catalog (`signingKey.keyFamily.<token>`). So:
//
//   A. every key algorithm a profile offers carries a name and a family,
//      the offer is `pki.signingKeyAlgorithms()` less what signs nothing
//      (ML-KEM), and `keyAlgs` is the same ids in the same order;
//   B. `pki.signingKeyFamily()` classifies every id of the registry as an
//      INDEPENDENT reading of the id does — written here from the
//      identifiers' own grammar, not from the registry's descriptors;
//   C. every full portal catalog words every family token, the choice and
//      the named default, each with its placeholders;
//   D. the page, drawn in every catalog's language with NO English to fall
//      back to, shows no raw id as a choice's label and no catalog key, and
//      its first choice names the default and the default's family;
//   E. the named default is `pki.defaultSigningKeyAlg()`, the Issuing CA's
//      algorithm, and is among the offered ids;
//   F. the `generate` act refuses a `key_alg` the profile does not offer —
//      ML-KEM, which signs nothing, and an id nobody knows — with a 400 and
//      STS-PORTAL-0643 before anything is generated, and still issues an
//      offered one (ML-DSA-65, the key's algorithm read back off the issued
//      certificate by node) and an empty one (the certificate authority's).
//
// Mutants: a family token without a catalog word (C, D), the bare id drawn
// again (D), ML-KEM left in the offer (A), a composite classified by its
// ML-DSA half only (B), the default not named (D, E), the act's check
// removed or run against `keyAlgs` with ML-KEM in it (F1, F2).
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const pki = require('../common/pki');
const keystore = require('../common/keystore');
const realms = require('../common/realms');
const keyMaterial = require('../common/crypto_impl/key_material');
const messages = require('../common/web_messages');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({
  name: 'portal_key_algorithm_labels',
  level: process.env.LOG_LEVEL || 'info' });

const CATALOGS = path.join(__dirname, '..', 'common', 'locales', 'portal');

const FAMILIES = ['classical', 'ml-dsa', 'slh-dsa', 'composite-ecdsa',
                  'composite-eddsa', 'composite-rsa'];

// THE INDEPENDENT READING (B): the family from the id's grammar alone.
function expectedFamily(id) {
  log.debug("Entering expectedFamily(). " + id);
  let out = null;
  if (/^(rsa-\d+|ec-p\d+|ed25519)$/.test(id)) {
    out = 'classical';
  } else if (/^ml-dsa-(44|65|87)$/.test(id)) {
    out = 'ml-dsa';
  } else if (/^slh-dsa-(sha2|shake)-\d+[sf]$/.test(id)) {
    out = 'slh-dsa';
  } else if (/^mldsa(44|65|87)-ecdsa-/.test(id)) {
    out = 'composite-ecdsa';
  } else if (/^mldsa(44|65|87)-ed(25519|448)-/.test(id)) {
    out = 'composite-eddsa';
  } else if (/^mldsa(44|65|87)-rsa\d+-/.test(id)) {
    out = 'composite-rsa';
  }
  log.debug("Leaving expectedFamily(). " + out);
  return out;
}

// The full catalogs: a regional overlay (`es-ES`, `fr-CA`, `zh-Hant-HK`)
// carries only what differs from the catalog of its language, which the
// browser's chain falls back to.
function fullCatalogs() {
  log.debug("Entering fullCatalogs().");
  const tags = fs.readdirSync(CATALOGS).filter(function (name) {
    return /\.json$/.test(name);
  }).map(function (name) {
    return name.replace(/\.json$/, '');
  });
  const out = tags.filter(function (tag) {
    const base = tag.replace(/-[A-Z]{2}$/, '');
    return base === tag || tags.indexOf(base) < 0;
  });
  log.debug("Leaving fullCatalogs(). " + out.join(','));
  return out;
}

function catalogOf(tag) {
  log.debug("Entering catalogOf(). " + tag);
  const out = JSON.parse(fs.readFileSync(path.join(CATALOGS, tag + '.json'),
                                         'utf8'));
  log.debug("Leaving catalogOf().");
  return out;
}

// A translator holding ONE catalog and no English, so a missing key draws
// as the key rather than as English.
function translatorFor(tag) {
  log.debug("Entering translatorFor(). " + tag);
  const own = catalogOf(tag);
  const flat = {};
  Object.keys(own).forEach(function (key) {
    flat['portal.' + key] = own[key];
  });
  const catalogs = {};
  catalogs[tag] = flat;
  const out = messages.WebTranslator.fromData({ catalogs: catalogs,
    negotiated: { locale: tag, chain: [tag], catalog: tag,
                  direction: 'ltr', matched: true } });
  log.debug("Leaving translatorFor().");
  return out;
}

function optionsOf(html) {
  log.debug("Entering optionsOf().");
  const out = [];
  const re = /<option value="([^"]*)">([^<]*)<\/option>/g;
  let m = re.exec(html);
  while (m) {
    out.push({ value: m[1], text: m[2] });
    m = re.exec(html);
  }
  log.debug("Leaving optionsOf(). " + out.length);
  return out;
}

// THE ACT, DRIVEN WITH ITS DOORS STUBBED (F). The person's register is
// answered here — no lock to contend, no cap, nothing written — so the act
// reaches `issueSigningKeyPair()`, which is the real one and is watched.
function actDoor(AccountSigningKey, seen) {
  log.debug("Entering actDoor().");
  const deps = AccountSigningKey.defaultDeps();
  const realPa = deps.personAssertions;
  const realPki = deps.pki;
  deps.personAssertions = Object.assign(Object.create(realPa), {
    holderLock: async function () {
      return { ok: true };
    },
    releaseHolderLock: async function () {
      return undefined;
    },
    atCap: function () {
      return false;
    },
    issuanceBegun: function () {
      return undefined;
    },
    issuanceEnded: function () {
      return undefined;
    },
    write: function () {
      return { ok: true };
    },
    recordFor: function () {
      return null;
    }
  });
  deps.pki = Object.assign(Object.create(realPki), {
    issueSigningKeyPair: async function (realmId, opts) {
      seen.push(opts);
      const out = await realPki.issueSigningKeyPair(realmId, opts);
      seen[seen.length - 1].result = out;
      return out;
    }
  });
  log.debug("Leaving actDoor().");
  return new AccountSigningKey(deps);
}

// One `generate`, answered into `{ status, code, body }`.
async function generate(door, keyAlg) {
  log.debug("Entering generate(). " + keyAlg);
  const out = { status: 0, code: '', body: null };
  const ctx = {
    audit: { record: function () {
      return undefined;
    } },
    websecurity: {
      attemptShared: async function () {
        return { ok: true };
      },
      addressOf: function () {
        return '192.0.2.1';
      }
    },
    errorCodes: errorCodes,
    baseUrlOf: function () {
      return 'https://sts.example';
    },
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    },
    refuse: function (res, status, code, why) {
      out.status = status;
      out.code = code;
      out.body = { why: why };
      return undefined;
    },
    json: function (res, status, body) {
      out.status = status;
      out.body = body;
      return undefined;
    }
  };
  await door.act(ctx, {}, {}, { username: 'pkal-' + process.pid,
                                realm: '' },
                 { action: 'generate', purpose: 'jwt', label: 'pkal',
                   key_alg: keyAlg });
  log.debug("Leaving generate(). " + out.status);
  return out;
}

async function run(t) {
  log.debug("Entering run().");
  await keystore.start();
  const built = pki.hasChain() ? { ok: true } : await pki.start({});
  t.check(built.ok, 'a certificate authority exists to offer keys from',
          (built.errors || []).join(' '));
  if (pki.ensureScope) {
    await pki.ensureScope(realms.currentId());
  }
  const AccountSigningKey =
    require('../portal/account_signing_key').AccountSigningKey;
  const door = new AccountSigningKey(AccountSigningKey.defaultDeps());
  const SigningKeyPages = require('../portal/web_signing_key');

  ['jwt', 'saml'].forEach(function (purpose) {
    const choices = door.keyAlgChoicesFor(purpose);
    const admitted = pki.signingKeyAlgorithms(undefined, purpose)
      .map(function (one) {
        return one.id;
      }).filter(function (id) {
        return !/^ml-kem-/.test(id);
      });
    t.check(choices.length > 0 && JSON.stringify(choices.map(function (one) {
      return one.id;
    })) === JSON.stringify(admitted),
    'A1. the ' + purpose + ' profile offers what the realm admits, less ' +
    'ML-KEM, in the registry\'s order',
    choices.length + ' of ' + admitted.length);
    const bare = choices.filter(function (one) {
      return !one.name || !one.family || / \(composite\)$/.test(one.name);
    });
    t.check(bare.length === 0,
            'A2. every ' + purpose + ' choice carries a name and a family',
            JSON.stringify(bare.slice(0, 3)));
    t.check(choices.some(function (one) {
      return one.family === 'ml-dsa';
    }) && choices.some(function (one) {
      return /^composite-/.test(one.family);
    }), 'A3. post-quantum and composite keys are among the ' + purpose +
        ' choices');
  });

  // A4: with keys.postQuantumSigning off, an RFC 7523 key is a JOSE key no
  // post-quantum algorithm may sign for, so the jwt profile offers only the
  // classical ones (and the act, held to this list, issues no other).
  const pqConfig = require('../common/config');
  pqConfig.setOverride('keys.postQuantumSigning', false);
  let offJwt = [];
  try {
    offJwt = door.keyAlgChoicesFor('jwt');
  } finally {
    pqConfig.clearOverride('keys.postQuantumSigning');
  }
  t.check(offJwt.length > 0 && offJwt.every(function (one) {
    return one.family === 'classical';
  }), 'A4. with keys.postQuantumSigning off, the jwt profile offers only ' +
      'classical keys', JSON.stringify(offJwt.map(function (one) {
    return one.id;
  })));

  const misread = keyMaterial.keyAlgIds().filter(function (id) {
    return pki.signingKeyFamily(id) !== expectedFamily(id);
  }).map(function (id) {
    return id + '=' + pki.signingKeyFamily(id) + '/' + expectedFamily(id);
  });
  t.check(misread.length === 0,
          'B1. every registry id is classified as its id reads',
          misread.join(' '));
  t.check(pki.signingKeyFamily('ml-kem-768') === null &&
          pki.signingKeyFamily('no-such-alg') === null,
          'B2. ML-KEM and an unknown id have no family');

  const tags = fullCatalogs();
  t.check(tags.indexOf('en') >= 0 && tags.length >= 10,
          'C0. the full portal catalogs are found', tags.join(','));
  const missing = [];
  tags.forEach(function (tag) {
    const own = catalogOf(tag);
    FAMILIES.forEach(function (family) {
      const text = own['signingKey.keyFamily.' + family];
      if (typeof text !== 'string' || !text.trim()) {
        missing.push(tag + ':' + family);
      }
    });
    if (!/\{name\}/.test(own['signingKey.keyChoice'] || '') ||
        !/\{family\}/.test(own['signingKey.keyChoice'] || '')) {
      missing.push(tag + ':keyChoice');
    }
    if (!/\{choice\}/.test(own['signingKey.keyCaNamed'] || '')) {
      missing.push(tag + ':keyCaNamed');
    }
  });
  t.check(missing.length === 0,
          'C1. every full catalog words every family, the choice and the ' +
          'named default', missing.join(' '));

  const profile = {
    id: 'jwt', keyAlgs: door.keyAlgChoicesFor('jwt').map(function (one) {
      return one.id;
    }),
    keyAlgChoices: door.keyAlgChoicesFor('jwt'),
    defaultKeyAlg: door.defaultKeyAlgFor('jwt')
  };
  const drawnBadly = [];
  tags.forEach(function (tag) {
    const own = catalogOf(tag);
    const options = optionsOf(
      SigningKeyPages.keyAlgOptions(profile, translatorFor(tag)));
    if (options.length !== profile.keyAlgChoices.length + 1) {
      drawnBadly.push(tag + ': ' + options.length + ' options');
      return;
    }
    options.forEach(function (option) {
      if (/signingKey\./.test(option.text) ||
          (option.value && option.text === option.value)) {
        drawnBadly.push(tag + ': ' + option.value + ' drawn "' +
                        option.text + '"');
      }
    });
    const named = profile.keyAlgChoices.filter(function (one) {
      return one.id === profile.defaultKeyAlg;
    })[0];
    const first = options[0].text;
    const familyWord = named
      ? own['signingKey.keyFamily.' + named.family] : null;
    if (!named || first.indexOf(named.name) < 0 ||
        first.indexOf(familyWord.replace(/&/g, '&amp;')) < 0) {
      drawnBadly.push(tag + ': default "' + first + '"');
    }
  });
  t.check(drawnBadly.length === 0,
          'D1. in every language each choice is a name and a family, never ' +
          'an id or a key, and the first names the default',
          drawnBadly.slice(0, 5).join(' | '));

  const chainAlg = String((pki.describe() || {}).keyAlg || '');
  t.check(profile.defaultKeyAlg &&
          profile.defaultKeyAlg === pki.defaultSigningKeyAlg(undefined,
                                                             'jwt') &&
          (!chainAlg || chainAlg === profile.defaultKeyAlg ||
           /^rsa-/.test(chainAlg)) &&
          profile.keyAlgs.indexOf(profile.defaultKeyAlg) >= 0,
          'E1. the named default is the Issuing CA\'s algorithm and is offered',
          profile.defaultKeyAlg + ' ' + chainAlg);
  const seen = [];
  const door2 = actDoor(AccountSigningKey, seen);
  const kem = await generate(door2, 'ml-kem-768');
  const unknown = await generate(door2, 'rsa-1024-nonsense');
  t.check(kem.status === HttpStatus.BAD_REQUEST &&
          kem.code === 'STS-PORTAL-0643' &&
          unknown.status === HttpStatus.BAD_REQUEST &&
          unknown.code === 'STS-PORTAL-0643' &&
          seen.length === 0,
          'F1. an ML-KEM key_alg and an unknown one are refused 400 ' +
          'STS-PORTAL-0643, and nothing is generated',
          JSON.stringify([kem.status, kem.code, unknown.status, unknown.code,
                          seen.length]));
  const offered = await generate(door2, 'ml-dsa-65');
  const issued = seen.length === 1 && seen[0].result && seen[0].result.ok
    ? seen[0].result.issued : null;
  let algorithm = '';
  try {
    algorithm = issued
      ? String(new nodeCrypto.X509Certificate(issued.certificatePem)
          .publicKey.asymmetricKeyType || '') : '';
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // node too old to name ML-DSA: the issued record's own word stands.
    algorithm = '';
  }
  t.check(offered.status === HttpStatus.OK && seen.length === 1 &&
          seen[0].keyAlg === 'ml-dsa-65' && issued &&
          issued.keyAlg === 'ml-dsa-65' &&
          (!algorithm || algorithm === 'ml-dsa-65'),
          'F2. an offered key_alg (ml-dsa-65) still issues a key pair of it',
          JSON.stringify([offered.status, offered.code,
                          (offered.body || {}).why, seen.length,
                          issued && issued.keyAlg, algorithm]));
  const empty = await generate(door2, '');
  t.check(empty.status === HttpStatus.OK && seen.length === 2 &&
          seen[1].keyAlg === undefined,
          'F3. an empty key_alg is the certificate authority\'s, as before',
          JSON.stringify([empty.status, empty.code, (empty.body || {}).why]));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'portal_key_algorithm_labels',
  describe: 'the portal\'s signing-key algorithm choice is a name and a ' +
            'family in every catalog language, names its default, and the ' +
            'act issues nothing it does not offer (#2713)',
  run: run
};
