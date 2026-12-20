// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// @ts-check
'use strict';

// tests/pki_approach_menus.js — THE CERTIFICATE WORKBENCH'S CRYPTOGRAPHIC
// APPROACH NARROWS BOTH ALGORITHM MENUS, AND THE ISSUE HOLDS IT (#3091).
//
// Choosing Pure post-quantum on Protocols → PKI left the Signature Algorithm
// menu offering RSA and ECDSA. Four things were wrong, and each has a section:
//
//   A. `signatureAlgorithms()` never read the approach: the menu was the
//      signing key's list and nothing else.
//   B. Choosing an approach left the draft's key algorithm where it was (the
//      classical default under Pure), so the Key Algorithm menu showed an
//      algorithm the draft did not hold and the signature menu, worked out
//      from that key, stayed classical. `view()` and the Apply button now
//      narrow the draft (`narrowToApproach()`).
//   C. The menus were redrawn only by a round trip. The page now narrows them
//      in the browser (`web_pki.ts`'s `wire()`), from the facts the view
//      hands it; this section holds the browser's answers to the model's for
//      every approach, key and signer, so the two cannot drift.
//   E. (#3100) The Signature Algorithm menu is the ISSUER's signature, so
//      under *Any* an RSA or ECDSA issuer still offers no post-quantum
//      signature — correct, and confusing, since the approach's note said
//      "every algorithm". A line under the menu now says why, and what to
//      choose, exactly when the approach allows a post-quantum signature
//      and the signer can make none; this section holds the page's answer
//      to one worked out here from the model.
//   D. `issue()` read nothing of the approach, so a draft saying Pure
//      post-quantum and holding an RSA key, or signed by an RSA issuer,
//      issued a classical certificate. It is refused now (STS-PKI-0334,
//      STS-PKI-0335), and the most basic case — Pure, a self-signed root,
//      nothing else touched — issues an ML-DSA certificate.
//
// The DOM half of `wire()` (the change listeners, the redrawn options) is
// not driven here: this harness has no DOM. What it redraws WITH is.

const authoring = require('../common/pki_authoring');
const pki = require('../common/pki');
const stsCrypto = require('../common/crypto');
const pkiAdmin = require('../admin-ui/pki_admin');
const PkiPage = require('../admin-ui/web_pki');
// The console's renderers draw in English here because common/i18n.ts
// installs node's default translator (#539).
require('../common/i18n');

const log = require('bunyan').createLogger({ name: 'pki_approach_menus',
  level: process.env.LOG_LEVEL || 'info' });

// A realm per section, for `tests/pki_authoring.js`'s reason: the store is
// partitioned by realm, and a section reusing another's would pass on what
// the one above it left behind.
const VIEW = 'approach-view';
const ISSUE = 'approach-issue';
const PARITY = 'approach-parity';

const MODES = ['any', 'classical', 'pure', 'composite', 'hybrid'];

function ids(rows) {
  log.debug("Entering ids().");
  log.debug("Leaving ids().");
  return (rows || []).map(function (one) {
    return one.id;
  }).join(',');
}

function errorsOf(outcome) {
  log.debug("Entering errorsOf().");
  log.debug("Leaving errorsOf().");
  return ((outcome && outcome.errors) || []).join(' ');
}

// The rule written out a SECOND time, independently of both the model and
// the page: a classical algorithm where the approach admits classical ones,
// a post-quantum one only of the families it names.
function allowedHere(modeId, row) {
  log.debug("Entering allowedHere().");
  const mode = authoring.PQ_MODES.filter(function (one) {
    return one.id === modeId;
  })[0];
  const out = row.kind !== 'pqc'
    ? !!mode.classical
    : mode.families.indexOf(row.family) >= 0;
  log.debug("Leaving allowedHere().");
  return out;
}

// A draft for a self-signed root, under an approach, narrowed as the page and
// the Apply button narrow it.
function rootDraft(realmId, modeId) {
  log.debug("Entering rootDraft().");
  const draft = authoring.applyProfile(
    Object.assign(authoring.defaultDraft(realmId), { pki_pq_mode: modeId }),
    'root-ca');
  log.debug("Leaving rootDraft().");
  return authoring.narrowToApproach(realmId, draft).draft;
}

async function run(t) {
  log.debug("Entering run().");
  const everyKey = authoring.keyAlgorithms('any');

  t.log.info('=== A. the signature menu is narrowed by the approach ===');
  const rsa = stsCrypto.keyMaterialKeyAlg('rsa-3072');
  const ec = stsCrypto.keyMaterialKeyAlg('ec-p384');
  const mldsa = everyKey.filter(function (one) {
    return one.family === 'ML-DSA';
  })[0];
  const composite = everyKey.filter(function (one) {
    return one.family === 'Composite ML-DSA';
  })[0];
  const mlkem = everyKey.filter(function (one) {
    return one.family === 'ML-KEM';
  })[0];
  t.check(!!mldsa && !!composite && !!mlkem,
          'the registry offers an ML-DSA, a composite and an ML-KEM key');
  t.equal(ids(authoring.signatureAlgorithms(rsa, 'pure')), '',
          'THE REPORTED BUG: an RSA signing key offers NO signature under ' +
          'Pure post-quantum — it offered all seven RSA ones');
  t.equal(ids(authoring.signatureAlgorithms(ec, 'composite')), '',
          'and an EC key offers none under Composite');
  const mldsaDesc = stsCrypto.keyMaterialKeyAlg(mldsa.id);
  const pureSigs = authoring.signatureAlgorithms(mldsaDesc, 'pure');
  t.check(pureSigs.length === 1 && pureSigs[0].kind === 'pqc' &&
          pureSigs[0].family === 'ML-DSA',
          'an ML-DSA key offers its own ML-DSA signature under Pure',
          ids(pureSigs));
  t.equal(ids(authoring.signatureAlgorithms(mldsaDesc, 'classical')), '',
          'and nothing under Classical');
  t.equal(ids(authoring.signatureAlgorithms(mldsaDesc, 'composite')), '',
          'nor under Composite, which names Composite ML-DSA only');
  t.check(authoring.signatureAlgorithms(
            stsCrypto.keyMaterialKeyAlg(composite.id), 'composite')
            .length === 1,
          'a composite key offers its composite signature under Composite');
  t.check(authoring.signatureAlgorithms(rsa, 'hybrid').length > 0 &&
          authoring.signatureAlgorithms(rsa, 'hybrid').every(function (one) {
            return one.kind !== 'pqc';
          }),
          'Hybrid signs classically: its post-quantum half is the ' +
          'alternative signature, in the X.509 (2019) extensions');
  t.equal(ids(authoring.signatureAlgorithms(rsa)),
          ids(authoring.signatureAlgorithms(rsa, 'any')),
          'with no approach named the list is the key\'s whole list, which ' +
          'is what `any` allows');
  everyKey.forEach(function (key) {
    const desc = stsCrypto.keyMaterialKeyAlg(key.id);
    MODES.forEach(function (modeId) {
      const sigs = authoring.signatureAlgorithms(desc, modeId);
      const all = authoring.signatureAlgorithms(desc);
      const expected = all.filter(function (one) {
        return allowedHere(modeId, one);
      });
      if (ids(sigs) !== ids(expected)) {
        t.check(false, 'the ' + key.id + ' key under ' + modeId + ' offers ' +
                'exactly what the rule allows', ids(sigs) + ' against ' +
                ids(expected));
      }
    });
  });
  t.check(true, 'every key under every approach offers exactly the ' +
          'signatures the rule allows, read against a second copy of it (' +
          everyKey.length + ' keys, ' + MODES.length + ' approaches)');

  t.log.info('=== B. the draft is narrowed to its approach ===');
  const pureView = authoring.view(VIEW,
    Object.assign(authoring.defaultDraft(VIEW), { pki_pq_mode: 'pure' }));
  const drawnKey = pureView.draft.pki_key_alg;
  t.check(pureView.keyAlgorithms.some(function (one) {
            return one.id === drawnKey;
          }),
          'the view draws Pure with a key algorithm its Key Algorithm menu ' +
          'offers — it kept the classical default the menu did not', drawnKey);
  const drawnDesc = stsCrypto.keyMaterialKeyAlg(drawnKey);
  t.check(!!drawnDesc && drawnDesc.kind === 'pqc' &&
          drawnDesc.family !== 'ML-KEM' && drawnDesc.family !== 'SLH-DSA',
          'and that key is the approach\'s first that signs and is quick to ' +
          'generate', drawnKey);
  t.check(pureView.signatureAlgorithms.length > 0 &&
          pureView.signatureAlgorithms.every(function (one) {
            return one.kind === 'pqc';
          }),
          'so the Signature Algorithm menu is post-quantum, and not empty, ' +
          'on the default (self-signed) profile', ids(pureView.signatureAlgorithms));
  t.check(!!pureView.everyKeyAlgorithm && !!pureView.everySignatureAlgorithm &&
          !!pureView.signaturesByKey,
          'the view carries what the page narrows the menus with');

  const keep = authoring.narrowToApproach(VIEW, Object.assign(
    authoring.defaultDraft(VIEW),
    { pki_pq_mode: 'classical', pki_key_alg: 'ec-p256' }));
  t.equal(keep.changed.join(','), '',
          'a key and a signature the approach offers are left alone');
  const moved = authoring.narrowToApproach(VIEW, Object.assign(
    rootDraft(VIEW, 'classical'),
    { pki_pq_mode: 'pure', pki_key_alg: 'ec-p256',
      pki_sig_alg: 'sha256-ecdsa' }));
  t.equal(moved.changed.join(','), 'pki_key_alg,pki_sig_alg',
          'a classical key and signature under Pure are both moved');
  t.equal(moved.draft.pki_sig_alg, '',
          'the signature goes back to "the right one for the signing key"');
  const appliedByButton = await pkiAdmin.pkiAction(Object.assign(
    { action: 'apply-profile' }, authoring.defaultDraft(VIEW),
    { pki_pq_mode: 'composite', pki_profile: 'root-ca' }));
  t.check(appliedByButton.ok &&
          (stsCrypto.keyMaterialKeyAlg(appliedByButton.draft.pki_key_alg) ||
           {}).family === 'Composite ML-DSA',
          'the Apply button beside the approach narrows the key too',
          appliedByButton.draft && appliedByButton.draft.pki_key_alg);

  t.log.info('=== D. the issue holds the approach ===');
  const pureRoot = await authoring.issue(ISSUE, Object.assign(
    rootDraft(ISSUE, 'pure'), { pki_dn_cn: 'Pure Root' }));
  t.check(pureRoot.ok, 'THE MOST BASIC CASE: Pure post-quantum and a ' +
          'self-signed root, nothing else touched, issues',
          errorsOf(pureRoot));
  const pureSig = pureRoot.ok
    ? stsCrypto.X509_SIG_ALGS[pureRoot.object.signatureAlg] || {} : {};
  t.check(pureRoot.ok && pureSig.kind === 'pqc' &&
          pureSig.family === 'ML-DSA' &&
          (stsCrypto.keyMaterialKeyAlg(pureRoot.object.keyAlg) || {})
            .family === 'ML-DSA',
          'and both its key and its signature are ML-DSA',
          pureRoot.ok ? pureRoot.object.keyAlg + ' / ' +
                        pureRoot.object.signatureAlg : '');

  const rsaUnderPure = await authoring.issue(ISSUE, Object.assign(
    authoring.applyProfile(authoring.defaultDraft(ISSUE), 'root-ca'),
    { pki_pq_mode: 'pure', pki_key_alg: 'rsa-3072' }));
  t.check(!rsaUnderPure.ok && /does not offer/.test(errorsOf(rsaUnderPure)),
          'an RSA key under Pure is refused before anything is generated',
          errorsOf(rsaUnderPure));
  const mldsaUnderClassical = await authoring.issue(ISSUE, Object.assign(
    authoring.applyProfile(authoring.defaultDraft(ISSUE), 'root-ca'),
    { pki_pq_mode: 'classical', pki_key_alg: mldsa.id }));
  t.check(!mldsaUnderClassical.ok &&
          /does not offer/.test(errorsOf(mldsaUnderClassical)),
          'and an ML-DSA key under Classical', errorsOf(mldsaUnderClassical));

  const ecRoot = await authoring.issue(ISSUE, Object.assign(
    rootDraft(ISSUE, 'classical'),
    { pki_key_alg: 'ec-p256', pki_dn_cn: 'EC Root' }));
  t.check(ecRoot.ok, 'a classical EC root issues', errorsOf(ecRoot));
  const leafUnderEc = await authoring.issue(ISSUE, Object.assign(
    authoring.applyProfile(authoring.defaultDraft(ISSUE), 'tls-server'),
    { pki_pq_mode: 'pure', pki_key_alg: mldsa.id,
      pki_issuer: ecRoot.ok ? ecRoot.object.id : '' }));
  t.check(!leafUnderEc.ok &&
          /cannot make any signature it allows/.test(errorsOf(leafUnderEc)) &&
          /Choose an issuer/.test(errorsOf(leafUnderEc)),
          'an ML-DSA leaf signed by an EC root under Pure is refused, and ' +
          'the sentence says to choose an issuer whose key can sign — until ' +
          'today it issued an ECDSA signature on a "post-quantum" certificate',
          errorsOf(leafUnderEc));
  const leafUnderPure = await authoring.issue(ISSUE, Object.assign(
    authoring.applyProfile(authoring.defaultDraft(ISSUE), 'tls-server'),
    { pki_pq_mode: 'pure', pki_key_alg: mldsa.id,
      pki_issuer: pureRoot.ok ? pureRoot.object.id : '' }));
  t.check(leafUnderPure.ok &&
          (stsCrypto.X509_SIG_ALGS[leafUnderPure.object.signatureAlg] || {})
            .kind === 'pqc',
          'and the same leaf under the Pure root issues, signed with ML-DSA',
          errorsOf(leafUnderPure));
  const anyLeaf = await authoring.issue(ISSUE, Object.assign(
    authoring.applyProfile(authoring.defaultDraft(ISSUE), 'tls-server'),
    { pki_pq_mode: 'any', pki_key_alg: mldsa.id,
      pki_issuer: ecRoot.ok ? ecRoot.object.id : '' }));
  t.check(anyLeaf.ok, 'under Any approach that mixture is still allowed — ' +
          'the approach is what refuses it, not the encoder', errorsOf(anyLeaf));
  const compositeRoot = await authoring.issue(ISSUE, Object.assign(
    rootDraft(ISSUE, 'composite'), { pki_dn_cn: 'Composite Root' }));
  t.check(compositeRoot.ok &&
          (stsCrypto.X509_SIG_ALGS[compositeRoot.object.signatureAlg] || {})
            .family === 'Composite ML-DSA',
          'a Composite self-signed root issues with a composite signature',
          errorsOf(compositeRoot));

  const marked = authoring.view(ISSUE, Object.assign(
    authoring.applyProfile(authoring.defaultDraft(ISSUE), 'tls-server'),
    { pki_pq_mode: 'pure' })).issuers;
  const byId = {};
  marked.forEach(function (one) {
    byId[one.id] = one;
  });
  t.check(ecRoot.ok && pureRoot.ok &&
          (byId[ecRoot.object.id] || {}).signsUnderApproach === false &&
          (byId[pureRoot.object.id] || {}).signsUnderApproach === true,
          'the Signed By menu\'s issuers say which can sign under the ' +
          'approach');
  t.check(ecRoot.ok && pki.issuers(ISSUE).length >= 2,
          'both roots are issuers in the realm');

  t.log.info('=== C. the browser narrows the menus exactly as the model ' +
             'does ===');
  // Issuers of each kind in a realm of their own, so the signer can be every
  // kind of key the page meets.
  const signers = [];
  for (const spec of [['classical', 'rsa-3072'], ['classical', 'ec-p384'],
                      ['pure', mldsa.id], ['composite', composite.id]]) {
    const made = await authoring.issue(PARITY, Object.assign(
      rootDraft(PARITY, spec[0]),
      { pki_key_alg: spec[1], pki_dn_cn: 'Parity ' + spec[1] }));
    t.check(made.ok, 'a ' + spec[1] + ' root issues for the comparison',
            errorsOf(made));
    if (made.ok) {
      signers.push(made.object.id);
    }
  }
  let compared = 0;
  let differed = 0;
  for (const modeId of MODES) {
    for (const profileId of ['root-ca', 'tls-server']) {
      const base = Object.assign(
        authoring.applyProfile(authoring.defaultDraft(PARITY), profileId),
        { pki_pq_mode: modeId });
      const wb = authoring.view(PARITY, base);
      const menus = PkiPage.menusOf(wb);
      if (ids(PkiPage.keyRowsFor(menus, modeId)) !==
          ids(authoring.keyAlgorithms(modeId))) {
        differed += 1;
        t.check(false, 'the page offers the model\'s keys under ' + modeId);
      }
      if (PkiPage.preferredKey(PkiPage.keyRowsFor(menus, modeId)) !==
          authoring.narrowToApproach(PARITY, Object.assign({}, base,
            { pki_key_alg: 'not-offered' })).draft.pki_key_alg) {
        differed += 1;
        t.check(false, 'the page falls back to the model\'s key under ' +
                modeId);
      }
      for (const key of authoring.keyAlgorithms(modeId)) {
        for (const issuerId of [''].concat(signers)) {
          const draft = Object.assign({}, base,
            { pki_key_alg: key.id, pki_issuer: issuerId });
          const model = authoring.signatureAlgorithms(
            authoring.signerDescriptorFor(PARITY, draft), modeId);
          const page = PkiPage.signatureRowsFor(menus, modeId,
            PkiPage.signerKeyAlg(menus, profileId, issuerId, key.id));
          compared += 1;
          if (ids(model) !== ids(page)) {
            differed += 1;
            t.check(false, 'the page and the model agree for ' + key.id +
                    ' under ' + modeId + ' (' + profileId + ', issuer ' +
                    (issuerId || 'none') + ')', ids(page) + ' against ' +
                    ids(model));
          }
        }
      }
      wb.issuers.forEach(function (one) {
        compared += 1;
        if (PkiPage.keySignsUnder(menus, modeId, one.keyAlg) !==
            one.signsUnderApproach) {
          differed += 1;
          t.check(false, 'the page marks ' + one.id + ' as the model does ' +
                  'under ' + modeId);
        }
      });
    }
  }
  t.check(compared > 100 && differed === 0,
          'the page\'s narrowing and the model\'s agree on every approach, ' +
          'profile, key and signer', compared + ' compared, ' + differed +
          ' differed');

  t.log.info('=== E. the line that says why the signature menu is ' +
             'narrower than the approach (#3100) ===');
  // The rule written out from the MODEL: the post-quantum families the
  // approach allows across the whole registry, and whether the signer's key
  // makes any of them.
  const familiesAllowed = function (modeId) {
    log.debug("Entering familiesAllowed().");
    const out = [];
    Object.keys(stsCrypto.X509_SIG_ALGS).forEach(function (id) {
      const spec = stsCrypto.X509_SIG_ALGS[id] || {};
      if (spec.kind === 'pqc' &&
          authoring.approachAllowsSignature(modeId, id) &&
          out.indexOf(spec.family) < 0) {
        out.push(spec.family);
      }
    });
    log.debug("Leaving familiesAllowed().");
    return out;
  };
  let hinted = 0;
  let unhinted = 0;
  let hintDiffered = 0;
  for (const modeId of MODES) {
    for (const profileId of ['root-ca', 'tls-server']) {
      const base = Object.assign(
        authoring.applyProfile(authoring.defaultDraft(PARITY), profileId),
        { pki_pq_mode: modeId });
      const menus = PkiPage.menusOf(authoring.view(PARITY, base));
      for (const key of authoring.keyAlgorithms(modeId)) {
        for (const issuerId of [''].concat(signers)) {
          const draft = Object.assign({}, base,
            { pki_key_alg: key.id, pki_issuer: issuerId });
          const makes = authoring.signatureAlgorithms(
            authoring.signerDescriptorFor(PARITY, draft), modeId);
          const families = familiesAllowed(modeId);
          const expected = families.length > 0 &&
            !makes.some(function (one) { return one.kind === 'pqc'; })
            ? families.join(',') : '';
          const page = PkiPage.signerShortfall(menus, modeId, profileId,
                                               issuerId, key.id);
          const got = page ? page.families.join(',') : '';
          if (expected) {
            hinted += 1;
          } else {
            unhinted += 1;
          }
          if (got !== expected) {
            hintDiffered += 1;
            t.check(false, 'the page says why the menu is narrower exactly ' +
                    'when the model says so, for ' + key.id + ' under ' +
                    modeId + ' (' + profileId + ', issuer ' +
                    (issuerId || 'none') + ')', got + ' against ' + expected);
          }
        }
      }
    }
  }
  t.check(hinted > 0 && unhinted > 0 && hintDiffered === 0,
          'the line is shown exactly when the approach allows a ' +
          'post-quantum signature the signer cannot make, on every ' +
          'approach, profile, key and signer', hinted + ' shown, ' +
          unhinted + ' not, ' + hintDiffered + ' differed');

  const tKit = require('../admin-ui/web_kit').context({}, true).t;
  const hintFor = function (modeId, issuerIndex) {
    log.debug("Entering hintFor().");
    const draft = Object.assign(
      authoring.applyProfile(authoring.defaultDraft(PARITY), 'tls-server'),
      { pki_pq_mode: modeId, pki_issuer: signers[issuerIndex] || '' });
    const wb = authoring.view(PARITY, draft);
    const html = PkiPage.certificateColumn({ workbench: wb }, wb.draft, tKit);
    const tag = (html.match(/<p class="pki-sig-hint"[^>]*>[^<]*<\/p>/) ||
                 [''])[0];
    const noneTag = (html.match(/<p class="pki-approach-none"[^>]*>/) ||
                     [''])[0];
    log.debug("Leaving hintFor().");
    return { shown: !!tag && !/ hidden>/.test(tag), tag: tag,
             noneShown: !!noneTag && !/ hidden>/.test(noneTag),
             issuer: wb.issuers.filter(function (one) {
               return one.id === signers[issuerIndex];
             })[0] || {} };
  };
  const rsaAny = hintFor('any', 0);
  t.check(rsaAny.shown &&
          rsaAny.tag.indexOf(PkiPage.menusOf({ issuers: [rsaAny.issuer] })
            .issuers[0].label) >= 0 &&
          /RSA/.test(rsaAny.tag) && /ML-DSA \/ SLH-DSA/.test(rsaAny.tag) &&
          /Signed By/.test(rsaAny.tag),
          'THE REPORTED CONFUSION: under Any, an RSA issuer draws a line ' +
          'naming the issuer and its key and saying what to choose',
          rsaAny.tag);
  t.check(hintFor('pure', 1).shown,
          'an ECDSA issuer under Pure post-quantum draws it too',
          hintFor('pure', 1).tag);
  t.check(!hintFor('classical', 0).shown && !hintFor('classical', 1).shown,
          'Classical only draws none: it allows no post-quantum signature',
          hintFor('classical', 0).tag);
  t.check(!hintFor('pure', 2).shown && !hintFor('any', 2).shown,
          'an ML-DSA issuer under Pure or Any draws none: its key makes a ' +
          'post-quantum signature the approach allows',
          hintFor('pure', 2).tag);
  t.check(!hintFor('composite', 3).shown,
          'nor a composite issuer under Composite',
          hintFor('composite', 3).tag);
  let bothShown = 0;
  let drawn = 0;
  for (const modeId of MODES) {
    for (let i = 0; i < signers.length; i++) {
      const one = hintFor(modeId, i);
      drawn += 1;
      if (one.shown && one.noneShown) {
        bothShown += 1;
        t.check(false, 'at most one of the two lines under ' + modeId +
                ' with signer ' + i, one.tag);
      }
    }
  }
  t.check(drawn > 0 && bothShown === 0,
          'at most one of the two lines under the menu is visible, on every ' +
          'approach and signer: the hint hides the empty menu\'s line',
          drawn + ' drawn, ' + bothShown + ' with both');
  const rsaPure = hintFor('pure', 0);
  t.check(rsaPure.shown && !rsaPure.noneShown,
          'an RSA issuer under Pure shows the hint and not the old line',
          rsaPure.tag);
  const mldsaClassical = hintFor('classical', 2);
  t.check(!mldsaClassical.shown && mldsaClassical.noneShown,
          'an ML-DSA issuer under Classical only keeps the old line: the ' +
          'menu is empty and no post-quantum family is allowed',
          mldsaClassical.tag);
  const ownKey = PkiPage.signerHintText(PkiPage.signerShortfall(
    PkiPage.menusOf(authoring.view(PARITY, rootDraft(PARITY, 'any'))),
    'any', 'root-ca', '', 'rsa-3072'), tKit);
  t.check(/its own/.test(ownKey) && /Key Algorithm/.test(ownKey),
          'a self-signed certificate with a classical key is told to choose ' +
          'a post-quantum Key Algorithm', ownKey);
  const anyNote = authoring.pqModeFor('any').note;
  t.check(/Signature Algorithm menu still lists only what the Signed By key/
            .test(anyNote),
          'the Any approach\'s note no longer promises that the signature ' +
          'menu lists every algorithm', anyNote);

  const paneJson = pkiAdmin.pkiView(undefined, Object.assign(
    authoring.defaultDraft(VIEW), { pki_pq_mode: 'pure' }));
  const html = pkiAdmin.paneHtml(paneJson, paneJson.workbench.draft,
    require('../admin-ui/web_kit').context({}, true).t);
  t.check(/<form[^>]*data-pki-menus="/.test(html),
          'the workbench form carries the facts its menus are redrawn from');
  const sigSelect = (html.match(/<select name="pki_sig_alg"[^>]*>[\s\S]*?<\/select>/) ||
                     [''])[0];
  t.check(sigSelect.length > 0 && !/rsa|ecdsa/i.test(
            sigSelect.replace(/<option value="">[^<]*<\/option>/, '')),
          'and the Signature Algorithm menu drawn under Pure names no RSA or ' +
          'ECDSA signature', sigSelect.slice(0, 300));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pki_approach_menus',
  describe: 'The Certificate Workbench\'s cryptographic approach narrows ' +
            'the Signature Algorithm and Key Algorithm menus, in the model ' +
            'and in the browser alike, and the issue refuses what it does ' +
            'not allow (#3091)',
  run: run
};
