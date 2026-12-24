// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/portal_offers.js
//
// ---------------------------------------------------------------------------
// THE USER PORTAL'S OFFER CATALOG (#2446), in process, in a throwaway realm.
//
// Each switch that hides a page, a Tokens and keys tab, or an enrolment
// card is turned off and on. The catalog, the account-api answer, and the
// page drawn from it have to move together. A credential already held
// keeps the page or the tab that removes it, and the enrolment does not.
// SSH has no such exception. Absent offers still draw the whole column.
// An administrator's portalPages switch hides a column page even then
// (#2452), and on does not bring a protocol-off page back. Each column
// page is turned on and off on its own. Pages outside the column are not.
// The claim-source callback follows its switch like the link (#2486).
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'portal_offers',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

function translator() {
  return {
    html: function (key) { return key; },
    text: function (key) { return key; },
    date: function () { return 'date'; }
  };
}

function differs(got, want) {
  const bad = [];
  ['pages', 'tabs', 'cards'].forEach(function (group) {
    Object.keys(want[group]).forEach(function (key) {
      if (!got[group] || got[group][key] !== want[group][key]) {
        bad.push(group + '.' + key + '=' +
          (got[group] && got[group][key]));
      }
    });
  });
  return bad.join(', ');
}

function at(cat, group, key) {
  return cat && cat[group] && cat[group][key];
}

async function call(fn) {
  try {
    return await Promise.resolve(fn());
  } catch (e) {
    return { threw: (e && e.message) || String(e) };
  }
}

async function run(t) {
  log.debug("Entering run().");
  require('../common/i18n');
  require('../common/app');
  const realms = require('../common/realms');
  const ldap = require('../ldap/ldap_server');
  const config = require('../common/config');
  const errorCodes = require('../common/error_codes');
  const mode = require('../common/mode');
  const authnPolicy = require('../common/authn_policy');
  const Offers = require('../portal/portal_offers');
  const PortalKit = require('../portal/web_portal_kit');
  const PortalShell = require('../portal/web_portal_shell');
const PortalAgentTabs = require('../portal/web_agent_tabs');
  const Overview = require('../portal/web_overview');
  const WalletPages = require('../portal/web_wallet');
  const DelegatePages = require('../portal/web_delegate');
  const ClaimPages = require('../portal/web_claim_sources');
  const OpenPgpPages = require('../portal/web_openpgp');
  const TokensPages = require('../portal/web_tokens_and_keys');
  const CibaPages = require('../portal/web_ciba');
  const walletMod = require('../portal/portal_wallet');
  const delegateMod = require('../portal/portal_delegate');
  const tokensMod = require('../portal/account_tokens');
  const pgpMod = require('../portal/account_openpgp');
  const claimsMod = require('../portal/portal_claim_sources');
  const certMod = require('../portal/portal_certificates');
  const sharedMod = require('../portal/portal_shared');
  const sshMod = require('../account-api/ssh_user_ca');
  const providers = require('../oauth-oidc/claims_providers');
  const credentials = require('../common/credentials');
  const hardware = require('../common/hardware_tokens');
  const photo = require('../common/profile_photo');
  const passkeys = require('../authn/webauthn_policy');

  const T = translator();
  const ctx = {
    BASE: '/account-api', PORTAL: '/portal', config: config,
    errorCodes: errorCodes,
    translatorFor: function () { return T; },
    json: function (res, status, body) {
      return { status: status, body: body };
    },
    refuse: function (res, status, code, errors) {
      return { status: status, code: code,
        body: { ok: false, errors: [].concat(errors) } };
    },
    audit: { record: function () {} }
  };
  const render = { t: T, query: {} };

  // --- A. the column and the pages, from offers ---------------------------
  const sharing = PortalKit.NAV.filter(function (one) {
    return one.key === 'sharing';
  })[0];
  const full = PortalShell.navBar('/portal', T, 'account');
  const hidden = PortalShell.navBar('/portal', T, 'account', {
    pages: { wallet: false, shared: false, sharedWithMe: false } });
  t.check(full.indexOf('/portal/wallet') >= 0 &&
    hidden.indexOf('/portal/wallet') < 0 &&
    hidden.indexOf('portal.section.sharing.title') < 0 &&
    hidden.indexOf('/portal/password') >= 0 &&
    sharing.items.length === 2,
    'A1. a false page leaves the column, an empty section follows, ' +
    'and NAV itself stays whole');
  const noOverview = PortalShell.navBar('/portal/applications', T,
    'account', { pages: { overview: false } });
  t.check(noOverview.indexOf('href="/portal"') < 0 &&
    noOverview.indexOf('href="/portal/password"') >= 0,
    'A1b. overview leaves the column when its page is off');
  t.check(PortalShell.offerKeyOf('/portal') === 'overview' &&
    PortalShell.offerKeyOf('/portal/wallet') === 'wallet' &&
    PortalShell.offerKeyOf('/portal/claim-sources') === 'claimSources' &&
    PortalShell.offerKeyOf('/portal/owned/roles') === 'ownedRoles' &&
    PortalShell.offerKeyOf('/portal/signing-key') === 'signingKey' &&
    PortalShell.offerKeyOf('/portal/claim-languages') === 'claimLanguages',
    'A2. overview and the hyphenated paths map to pages members');
  t.check(PortalShell.pageHidden('/portal',
      { pages: { overview: false } }) === true &&
    PortalShell.pageHidden('/portal/activate',
      { pages: { overview: false } }) === false &&
    PortalShell.pageHidden('/portal', null) === false &&
    PortalShell.turnedOff(T).indexOf('portal.page.turnedOff') >= 0,
    'A2b. a false page is hidden, a page outside the column is not, ' +
    'and absent offers hide nothing');

  const overviewView = {
    username: 'a', sub: 'urn:uuid:a', sessionEnds: 1,
    mechanisms: { backupCodes: {} },
    signOn: { amr: [], acr: '0' }
  };
  const overviewOff = Overview.overview(overviewView, {
    t: T,
    me: { offers: { pages: { keys: false }, cards: { deviceBound: false } } }
  });
  const overviewAll = Overview.overview(overviewView, { t: T });
  t.check(overviewOff.indexOf('portal.overview.deviceBound') < 0 &&
    overviewOff.indexOf('/portal/keys') < 0 &&
    overviewOff.indexOf('/portal/password') >= 0 &&
    overviewAll.indexOf('portal.overview.deviceBound') >= 0 &&
    overviewAll.indexOf('/portal/keys') >= 0,
    'A3. overview drops the device-bound row and the keys link, and ' +
    'draws both when offers are absent');
  const noLinks = Overview.overview(overviewView, { t: T, me: { offers: {
    pages: { password: false, mfa: false } } } });
  t.check(noLinks.indexOf('/portal/password') < 0 &&
    noLinks.indexOf('/portal/mfa') < 0 &&
    noLinks.indexOf('portal.overview.password') >= 0 &&
    overviewAll.indexOf('/portal/password') >= 0 &&
    overviewAll.indexOf('/portal/mfa') >= 0,
    'A3b. overview drops the password and authenticator links when ' +
    'those pages are hidden, and draws them when offers are absent');

  const walletOff = WalletPages.render({ enabled: false, ok: true,
    configurations: [], modes: [] }, render);
  const walletBare = WalletPages.render({ configurations: [], modes: [] },
    render);
  t.check(walletOff.indexOf('portalWallet.heading') >= 0 &&
    walletOff.indexOf('wallet-make') < 0 &&
    walletOff.indexOf('wallet-none') < 0 &&
    walletBare.indexOf('wallet-none') >= 0,
    'A4. wallet draws the heading only when enabled is false, and the ' +
    'form when enabled is omitted');

  const delegateOff = DelegatePages.render({
    enabled: false, mayAct: 'uid=bob', delegate: { kind: 'person' }
  }, render);
  const delegateBare = DelegatePages.render({ mayAct: '' }, render);
  t.check(delegateOff.indexOf('portalDelegate.heading') >= 0 &&
    delegateOff.indexOf('portalDelegate.currentPerson') >= 0 &&
    delegateOff.indexOf('delegate-search') < 0 &&
    delegateBare.indexOf('delegate-search') >= 0,
    'A5. delegate keeps the heading and the current party, and drops ' +
    'the forms only when enabled is false');

  const claimView = { providers: [
    { id: 'stale1', name: 'S', issuer: 'https://s.example', claims: ['a'],
      delivery: 'aggregated', link: { stale: true, linkedAt: 1 } },
    { id: 'open1', name: 'O', issuer: 'https://o.example', claims: ['b'],
      delivery: 'aggregated', link: null }
  ] };
  const claimOff = ClaimPages.render(
    Object.assign({ enabled: false }, claimView), render);
  const claimBare = ClaimPages.render(claimView, render);
  t.check(claimOff.indexOf('claim-source-unlink-stale1') >= 0 &&
    claimOff.indexOf('claim-source-link-stale1') < 0 &&
    claimOff.indexOf('claim-source-link-open1') < 0 &&
    claimBare.indexOf('claim-source-link-open1') >= 0 &&
    claimBare.indexOf('claim-source-link-stale1') >= 0,
    'A6. claim sources keep Unlink and drop Link when enabled is false');

  const pgpView = {
    mail: 'a@b.test',
    key: { fingerprint: 'aa', version: '6', algorithm: 'ed25519',
      userIds: ['a'] },
    wkd: { enabled: true, domainServed: true, optedIn: false },
    mailEncryption: {}
  };
  const pgpOff = OpenPgpPages.render(pgpView,
    { t: T, me: { offers: { cards: { openpgpEnrol: false } } } });
  const pgpAll = OpenPgpPages.render({ mailEncryption: {} }, { t: T });
  t.check(pgpOff.indexOf('portalOpenpgp.register.heading') < 0 &&
    pgpOff.indexOf('value="publish"') < 0 &&
    pgpOff.indexOf('portalOpenpgp.key.heading') >= 0 &&
    pgpOff.indexOf('portalOpenpgp.mail.heading') >= 0 &&
    pgpAll.indexOf('id="openpgp-none"') >= 0 &&
    pgpAll.indexOf('portalOpenpgp.register.heading') >= 0,
    'A7. OpenPGP drops registration and publication, and keeps the key ' +
    'and the mail card');

  const tokenHtml = TokensPages.render(
    { piv: { profiles: ['piv-auth'] } },
    { t: T, query: {}, me: { offers: {
      tabs: { ssh: false }, cards: { pivEnrol: false } } } });
  t.check(tokenHtml.indexOf('#tk-piv') >= 0 &&
    tokenHtml.indexOf('#tk-ssh') < 0 &&
    tokenHtml.indexOf('portalTokens.piv.heading') < 0,
    'A8. the SSH tab is dropped, and the PIV form is dropped while the ' +
    'PIV tab stays');

  const bothOff = CibaPages.render({ gnap: [] }, { t: T, me: { offers: {
    cards: { ciba: false, gnap: false } } } });
  const gnapOnly = CibaPages.render({ gnap: [{
    id: 'g1', rights: [], display: 'd', client: 'c', expiresAt: 1
  }] }, { t: T, me: { offers: { cards: { ciba: false, gnap: true } } } });
  const gnapEmpty = CibaPages.render({ gnap: [] }, { t: T, me: { offers: {
    cards: { ciba: false, gnap: true } } } });
  const cibaAll = CibaPages.render({ gnap: [] }, { t: T });
  t.check(bothOff.indexOf('ciba-set-code') < 0 &&
    bothOff.indexOf('portalCiba.gnap.heading') < 0 &&
    gnapOnly.indexOf('ciba-set-code') < 0 &&
    gnapOnly.indexOf('portalCiba.gnap.heading') >= 0 &&
    gnapEmpty.indexOf('portalCiba.gnap.heading') >= 0 &&
    gnapEmpty.indexOf('ciba-set-code') < 0 &&
    cibaAll.indexOf('ciba-set-code') >= 0,
    'A9. the CIBA page draws each family from its card, and both when ' +
    'offers are absent');

  // --- B. the catalog, in a realm of its own ------------------------------
  const stamp = Date.now().toString(36);
  const id = 'po-' + stamp;
  const user = 'po' + stamp;
  const made = realms.create({ id: id, name: id,
    description: 'Created by ' + __filename });
  t.check(made.ok, 'a trust realm to work in',
    (made.errors || []).join(' '));
  if (!made.ok) {
    log.debug("Leaving run(). No realm.");
    return;
  }
  const touched = [];
  let providerId = '';
  let probeProviderId = '';
  let policySaved = false;
  function set(key, value) {
    if (touched.indexOf(key) < 0) {
      touched.push(key);
    }
    return config.setOverride(key, value);
  }
  try {
    await realms.run(made.realm, async function () {
      ldap.createUser(user, { invent: false });
      const heldAll = {
        passkey: true, appPassword: true, hardware: true, hotp: true,
        yubiotp: true, piv: true, openpgp: true, smime: true,
        selfIssued: true,
        supervisor: true
      };
      // Protocols a fresh realm leaves off are turned on first, so every
      // column page can be shown. Kerberos needs its own name before it
      // can be enabled. Claim sources need one registered provider. Each
      // is put back before B2, which still expects both of those off.
      const krbRealm = ('PO' + stamp + '.TEST').toUpperCase();
      const krbNamed = set('krb5.realm', krbRealm);
      let krbReady = false;
      if (krbNamed.ok) {
        krbReady = set('krb5.enabled', true).ok === true;
      }
      set('uma.enabled', true);
      set('oauth2.deviceAuthorization', true);
      set('authzen.accessRequestForm', true);
      // Self-service (#1395) is off in every realm until its master
      // switch is on.
      set('selfService.enabled', true);
      const probeId = 'q' + stamp;
      const probeIssuer = 'https://probe-' + stamp + '.example';
      const probeStored = providers.save({
        id: probeId, issuer: probeIssuer,
        authorizationEndpoint: probeIssuer + '/authorize',
        tokenEndpoint: probeIssuer + '/token',
        claimsEndpoint: probeIssuer + '/userinfo',
        jwksUri: probeIssuer + '/jwks', clientId: 'portal-offers',
        authMethod: 'client_secret_basic', scope: 'openid',
        claims: ['credit_score'], delivery: 'aggregated'
      }, 's3cret');
      if (probeStored === '') {
        probeProviderId = probeId;
      }
      t.check(krbNamed.ok === true && krbReady && probeStored === '',
        'D1a. Kerberos has its own name and a claims provider is ' +
        'registered, so those pages can be shown',
        ((krbNamed.errors || []).join(' ') + ' krb=' + krbReady + ' ' +
          String(probeStored)));
      const column = [];
      PortalKit.NAV.forEach(function (section) {
        section.items.forEach(function (item) {
          column.push({
            key: PortalShell.offerKeyOf(item.path), path: item.path
          });
        });
      });
      // The tabs of Agents have a switch each, as pages do (#3272).
      const tabKeys = PortalAgentTabs.TABS.map(function (one) {
        column.push({ key: one.key, path: one.path });
        return one.key;
      });
      const settingKeys = {};
      const missing = [];
      config.SETTINGS.forEach(function (row) {
        if (row.group === 'Portal pages') {
          const full = String(row.key || '');
          const key = full.slice('portalPages.'.length);
          if (full.indexOf('portalPages.') !== 0) {
            missing.push('key:' + full);
          } else {
            settingKeys[key] = true;
          }
          // The Overview's two self-edit switches are the one pair a
          // fresh install leaves OFF (#2484): a person editing their own
          // directory attributes is something an administrator opts in
          // to. Every other page is shown with no override.
          const offByDefault =
            full === 'portalPages.overview.updateCore' ||
            full === 'portalPages.overview.updateExtended';
          if (row.type !== 'bool') {
            missing.push('row:' + full);
          } else if (row.dflt !== !offByDefault) {
            missing.push('row:' + full);
          }
        }
      });
      const offered = Offers.decide(heldAll).pages || {};
      const seen = {};
      const extra = [];
      column.forEach(function (item) {
        if (seen[item.key]) {
          missing.push('dup:' + item.key);
        }
        seen[item.key] = true;
        if (!settingKeys[item.key]) {
          missing.push('setting:' + item.key);
        }
        if (offered[item.key] !== true) {
          missing.push(item.key + '=' + offered[item.key]);
        }
        delete settingKeys[item.key];
      });
      ['section.owned', 'section.sharing', 'section.signIn',
       'overview.updateCore', 'overview.updateExtended'].forEach(
        function (key) {
          if (!settingKeys[key]) {
            missing.push('kept:' + key);
          }
          delete settingKeys[key];
        });
      Object.keys(settingKeys).forEach(function (key) {
        extra.push(key);
      });
      Object.keys(offered).forEach(function (key) {
        const found = column.some(function (item) {
          return item.key === key;
        });
        if (!found) {
          extra.push('pages.' + key);
        }
      });
      t.check(column.length === 41 && missing.length === 0 &&
        extra.length === 0,
        'D1. the column, the Portal pages settings and offers.pages ' +
        'name the same pages, and each is shown with no override (the ' +
        'Overview self-edits stay off until an administrator opts in)',
        missing.concat(extra).join(', '));
      const ownedKeys = [];
      PortalKit.NAV.forEach(function (section) {
        if (section.key !== 'owned') {
          return;
        }
        section.items.forEach(function (item) {
          ownedKeys.push(PortalShell.offerKeyOf(item.path));
        });
      });
      ownedKeys.push(...tabKeys);
      ownedKeys.forEach(function (key) {
        set('portalPages.' + key, true);
      });
      const sectionOff = set('portalPages.section.owned', false);
      const hiddenOwned = Offers.decide(heldAll).pages || {};
      const stillShown = ownedKeys.filter(function (key) {
        return hiddenOwned[key] !== false;
      });
      config.clearOverride('portalPages.section.owned');
      const restoredOwned = Offers.decide(heldAll).pages || {};
      const notBack = ownedKeys.filter(function (key) {
        return restoredOwned[key] !== true;
      });
      ownedKeys.forEach(function (key) {
        config.clearOverride('portalPages.' + key);
      });
      const accountKey = config.SETTINGS.some(function (row) {
        return row.key === 'portalPages.section.account';
      });
      t.check(sectionOff.ok === true && stillShown.length === 0 &&
          hiddenOwned.overview === true && notBack.length === 0 &&
          accountKey === false,
          'D1b. turning Resources I own off hides every page in it and ' +
          'leaves Overview shown; Your account has no section switch',
          stillShown.concat(notBack).join(', ') + ' overview=' +
          hiddenOwned.overview);
      // Hiding the page must leave the protocol switch that offers it on.
      const protocolOf = {
        signals: 'ssf.enabled',
        signIns: 'risk.assessSignIns',
        gnap: 'gnap.enabled',
        shared: 'uma.enabled',
        sharedWithMe: 'uma.enabled',
        keys: 'webauthn.enabled',
        appPasswords: 'appPasswords.enabled',
        kerberos: 'krb5.enabled',
        delegate: 'delegation.enabled',
        wallet: 'oid4vci.enabled',
        ciba: 'gnap.enabled',
        accessRequests: 'authzen.accessRequests',
        accessRequest: 'authzen.accessRequestForm',
        device: 'oauth2.deviceAuthorization',
        claimSources: 'oauth2.claimsAggregation',
        connectedAccounts: 'federation.enabled',
        selfService: 'selfService.enabled'
      };
      column.forEach(function (item) {
        const key = item.key;
        const path = item.path;
        const href = 'href="' + path + '"';
        const neighbor = path === '/portal/password' ? '/portal/mfa' :
          '/portal/password';
        const neighborHref = 'href="' + neighbor + '"';
        // The open page is a span with no href, so the page under test
        // is never the active one, and the neighbor is a different page.
        const active = path === '/portal/applications' ? '/portal/email' :
          '/portal/applications';
        const turnedOn = set('portalPages.' + key, true);
        const onCat = Offers.decide(heldAll);
        const onOffers = { pages: onCat.pages };
        const onNav = PortalShell.navBar(active, T, 'account', onOffers);
        const turnedOff = set('portalPages.' + key, false);
        const offCat = Offers.decide(heldAll);
        const offOffers = { pages: offCat.pages };
        const offNav = PortalShell.navBar(active, T, 'account', offOffers);
        const proto = protocolOf[key];
        const protoStill = !proto || config.value(proto) !== false;
        config.clearOverride('portalPages.' + key);
        const back = Offers.decide(heldAll);
        const parts = [];
        if (!turnedOn.ok || !turnedOff.ok) {
          parts.push('set');
        }
        if (!onCat.pages || onCat.pages[key] !== true) {
          parts.push('catalog-on=' +
            (onCat.pages && onCat.pages[key]));
        }
        if (PortalShell.pageHidden(path, onOffers) !== false) {
          parts.push('hidden-on');
        }
        // A tab is not in the column; its own bar leaves it out (#3272).
        const tabbed = tabKeys.indexOf(key) >= 0;
        const barred = function (offers) {
          return PortalAgentTabs.shown(offers).some(function (one) {
            return one.key === key;
          });
        };
        if (tabbed ? !barred(onOffers) : onNav.indexOf(href) < 0) {
          parts.push('nav-on');
        }
        if (!offCat.pages || offCat.pages[key] !== false) {
          parts.push('catalog-off=' +
            (offCat.pages && offCat.pages[key]));
        }
        if (PortalShell.pageHidden(path, offOffers) !== true) {
          parts.push('hidden-off');
        }
        if (tabbed ? barred(offOffers) : offNav.indexOf(href) >= 0) {
          parts.push('nav-off');
        }
        if (offNav.indexOf(neighborHref) < 0) {
          parts.push('neighbor');
        }
        if (!protoStill) {
          parts.push('protocol=' + proto);
        }
        if (!back.pages || back.pages[key] !== true) {
          parts.push('restored=' + (back.pages && back.pages[key]));
        }
        t.check(parts.length === 0,
          'D1b. ' + key + ' is shown when its switch is on and hidden ' +
          'when it is off',
          parts.join(', '));
      });
      column.forEach(function (item) {
        set('portalPages.' + item.key, false);
      });
      const allOff = Offers.decide(heldAll);
      const outside = ['/portal/activate', '/portal/reset-password',
        '/portal/forgot-password', '/portal/callback'];
      const outsideBad = [];
      outside.forEach(function (path) {
        if (PortalShell.pageHidden(path, allOff)) {
          outsideBad.push(path);
        }
      });
      column.forEach(function (item) {
        config.clearOverride('portalPages.' + item.key);
      });
      t.check(outsideBad.length === 0 && sharing.items.length === 2,
        'D1c. activation, reset and the callback stay reachable while ' +
        'every column page is off, and the column list is unchanged',
        outsideBad.join(', '));
      // clearOverride of krb5.enabled drops the written seed, and the
      // service default, which is on, would show the page. Setting the
      // switch off is what hides it. The probe provider has to go before
      // B2, which expects claim sources hidden.
      if (probeProviderId) {
        try {
          providers.remove(probeProviderId);
        } catch (e) {
          log.debug("Caught in run(): " + ((e && e.message) || e));
        }
        probeProviderId = '';
      }
      set('krb5.enabled', false);
      set('uma.enabled', false);
      set('oauth2.deviceAuthorization', false);
      set('authzen.accessRequestForm', false);
      set('selfService.enabled', false);
      set('uma.enabled', true);
      set('portalPages.shared', true);
      const bothOn = Offers.decide({});
      set('uma.enabled', false);
      const protoOff = Offers.decide({});
      t.check(bothOn.pages.shared === true &&
        protoOff.pages.shared === false,
        'D2. an administrator on does not bring back a page the ' +
        'protocol has turned off');
      const caller = { username: user, realm: id,
        sub: 'urn:uuid:00000000-0000-4000-8000-000000000099' };
      const wallet = new walletMod.PortalWallet(
        walletMod.PortalWallet.defaultDeps());
      const delegate = new delegateMod.PortalDelegate(
        delegateMod.PortalDelegate.defaultDeps());
      const tokens = new tokensMod.AccountTokens(
        tokensMod.AccountTokens.defaultDeps());
      const openpgp = new pgpMod.AccountOpenPgp(
        pgpMod.AccountOpenPgp.defaultDeps());
      const claims = new claimsMod.PortalClaimSources(
        claimsMod.PortalClaimSources.defaultDeps());
      const certs = new certMod.PortalCertificates(
        certMod.PortalCertificates.defaultDeps());
      const shared = new sharedMod.PortalShared(
        sharedMod.PortalShared.defaultDeps());
      const ssh = new sshMod.AccountSshUserCa(
        sshMod.AccountSshUserCa.defaultDeps());
      const issue = ssh.accountOperations(ctx).filter(function (op) {
        return op.operationId === 'issueSshCertificate';
      })[0];

      const live = await Offers.forPerson(user);
      const bare = Offers.decide({});
      t.check(differs(live, bare) === '',
        'B1. a person who holds nothing is the catalog with no holdings',
        differs(live, bare));
      function shown(group, key) {
        return at(Offers.decide({}), group, key);
      }
      t.check(shown('pages', 'signals') ===
          (config.value('ssf.enabled') !== false) &&
        shown('pages', 'signIns') ===
          (config.value('risk.assessSignIns') !== false) &&
        shown('pages', 'gnap') ===
          (config.value('gnap.enabled') !== false) &&
        shown('pages', 'wallet') ===
          (config.value('oid4vci.enabled') !== false) &&
        shown('pages', 'delegate') ===
          (config.value('delegation.enabled') !== false) &&
        shown('pages', 'kerberos') === false &&
        shown('pages', 'shared') ===
          (config.value('uma.enabled') === true) &&
        shown('pages', 'claimSources') === false &&
        shown('pages', 'device') ===
          !!config.value('oauth2.deviceAuthorization') &&
        shown('pages', 'connectedAccounts') ===
          !!config.value('federation.enabled') &&
        shown('cards', 'deviceBound') ===
          (config.value('authn.deviceBoundSessions') === true) &&
        shown('cards', 'photoUpload') ===
          (config.value('profilePhoto.selfService') === true) &&
        shown('cards', 'scep') ===
          (config.value('scep.enabled') !== false && mode.answersScep()) &&
        shown('tabs', 'ssh') ===
          (config.value('pki.sshUserCaOffered') !== false),
        'B2. a fresh realm follows each switch, including Kerberos off ' +
        'and no claim provider');

      const simple = [
        ['ssf.enabled', 'pages', 'signals'],
        ['risk.assessSignIns', 'pages', 'signIns'],
        ['gnap.enabled', 'pages', 'gnap'],
        ['gnap.enabled', 'cards', 'gnap'],
        ['oid4vci.enabled', 'pages', 'wallet'],
        ['delegation.enabled', 'pages', 'delegate'],
        ['oauth2.deviceAuthorization', 'pages', 'device'],
        ['federation.enabled', 'pages', 'connectedAccounts'],
        ['selfService.enabled', 'pages', 'selfService'],
        ['authn.deviceBoundSessions', 'cards', 'deviceBound'],
        ['risc.enabled', 'cards', 'risc'],
        ['caep.enabled', 'cards', 'caep'],
        ['acme.enabled', 'cards', 'acme'],
        ['est.enabled', 'cards', 'est'],
        ['devices.browserDevices', 'cards', 'rememberBrowser'],
        ['profilePhoto.selfService', 'cards', 'photoUpload'],
        ['pki.personSelfService', 'cards', 'signingKeyGenerate'],
        ['appPasswords.enabled', 'cards', 'appPasswordCreate'],
        ['openpgp.offered', 'cards', 'openpgpEnrol'],
        ['piv.offered', 'cards', 'pivEnrol'],
        ['piv.offered', 'tabs', 'piv'],
        ['hardwareTokens.offered', 'tabs', 'hardware'],
        ['pki.sshUserCaOffered', 'tabs', 'ssh'],
        ['oauth2.ciba', 'cards', 'ciba']
      ];
      simple.forEach(function (row) {
        const off = set(row[0], false);
        const down = Offers.decide({});
        const on = set(row[0], true);
        const up = Offers.decide({});
        config.clearOverride(row[0]);
        t.check(off.ok && on.ok && at(down, row[1], row[2]) === false &&
          at(up, row[1], row[2]) === true,
          'B3. ' + row[0] + ' hides and shows ' + row[1] + '.' + row[2],
          ((off.errors || []).concat(on.errors || [])).join(' '));
      });

      set('gnap.enabled', false);
      set('oauth2.ciba', false);
      t.check(at(Offers.decide({}), 'pages', 'ciba') === false,
        'B4. the CIBA page is hidden when GNAP and CIBA are both off');
      set('oauth2.ciba', true);
      t.check(at(Offers.decide({}), 'pages', 'ciba') === true &&
        at(Offers.decide({}), 'cards', 'gnap') === false,
        'B5. CIBA alone keeps the page and hides the GNAP cards');
      config.clearOverride('gnap.enabled');
      config.clearOverride('oauth2.ciba');

      set('uma.enabled', true);
      set('uma.ownerAlfaEditing', true);
      set('xacml.enabled', false);
      t.check(at(Offers.decide({}), 'pages', 'shared') === true &&
        at(Offers.decide({}), 'pages', 'sharedWithMe') === true &&
        at(Offers.decide({}), 'cards', 'alfa') === false,
        'B6. UMA shows Sharing, and XACML off hides the ALFA editor');
      let sharedView = null;
      try {
        sharedView = shared.view(user, 1);
      } catch (e) {
        t.check(false, 'B7. the sharing view can be read',
          (e && e.message) || String(e));
      }
      if (sharedView) {
        t.check(sharedView.ok === true && sharedView.alfaEditing === false,
          'B7. the sharing view agrees, alfa off while XACML is off',
          JSON.stringify(sharedView).slice(0, 240));
      }
      set('xacml.enabled', true);
      t.check(at(Offers.decide({}), 'cards', 'alfa') === true,
        'B8. ALFA is offered when UMA, the editor and XACML are on');
      if (sharedView && sharedView.ok) {
        const again = shared.view(user, 1);
        t.check(again.alfaEditing === true,
          'B8. the sharing view agrees once XACML is on',
          JSON.stringify(again && again.alfaEditing));
      }
      config.clearOverride('uma.enabled');
      config.clearOverride('uma.ownerAlfaEditing');
      config.clearOverride('xacml.enabled');

      const scepWant = config.value('scep.enabled') !== false &&
        mode.answersScep();
      t.check(certs.enabled(ctx, 'scep') === scepWant &&
        at(Offers.decide({}), 'cards', 'scep') === scepWant,
        'B9. the SCEP card matches the certificate page');
      set('scep.enabled', false);
      t.check(certs.enabled(ctx, 'scep') === false &&
        at(Offers.decide({}), 'cards', 'scep') === false,
        'B10. SCEP off hides the card and the page flag together');
      config.clearOverride('scep.enabled');

      set('authzen.enabled', false);
      t.check(at(Offers.decide({}), 'pages', 'accessRequests') === false &&
        at(Offers.decide({}), 'pages', 'accessRequest') === false,
        'B11. AuthZEN off hides both access-request pages');
      config.clearOverride('authzen.enabled');
      set('xacml.enabled', false);
      t.check(at(Offers.decide({}), 'pages', 'accessRequests') === false,
        'B12. XACML off hides the access-request list');
      config.clearOverride('xacml.enabled');
      set('authzen.accessRequests', false);
      t.check(at(Offers.decide({}), 'pages', 'accessRequests') === false,
        'B13. authzen.accessRequests off hides the list');
      config.clearOverride('authzen.accessRequests');
      t.check(at(Offers.decide({}), 'pages', 'accessRequest') ===
          (config.value('authzen.accessRequestForm') === true),
        'B14. the form page follows authzen.accessRequestForm exactly');
      set('authzen.accessRequestForm', true);
      t.check(at(Offers.decide({}), 'pages', 'accessRequest') === true &&
        at(Offers.decide({}), 'pages', 'accessRequests') === true,
        'B15. the form switch shows Your access request, and the list ' +
        'stays');
      config.clearOverride('authzen.accessRequestForm');

      set('webauthn.enabled', false);
      t.check(at(Offers.decide({}), 'pages', 'keys') === false &&
        at(Offers.decide({}), 'cards', 'passkeyEnrol') === false &&
        at(Offers.decide({ passkey: true }), 'pages', 'keys') === true &&
        at(Offers.decide({ passkey: true }), 'cards', 'passkeyEnrol') ===
          false,
        'B16. a passkey already held keeps the page and not enrolment');
      t.check(errorCodes.codeOf(passkeys.enrolmentAllowed()) ===
        'STS-AUTHN-0044',
        'B17. WebAuthn off is the enrolment refusal the ceremony already ' +
        'uses');
      config.clearOverride('webauthn.enabled');

      const created = credentials.createAppPassword(user,
        { name: 'mail', doors: ['ldap'] });
      t.check(created.ok === true && !!created.id,
        'B18. an app password can be created while the switch is on',
        JSON.stringify(created.errors || created));
      if (created.ok) {
        set('appPasswords.enabled', false);
        const held = await Offers.forPerson(user);
        const second = credentials.createAppPassword(user,
          { name: 'mail2', doors: ['ldap'] });
        const revoked = credentials.revokeAppPassword(user, created.id);
        t.check(held.pages.appPasswords === true &&
          held.cards.appPasswordCreate === false &&
          errorCodes.codeOf(second) === 'STS-AUTHN-0218' &&
          revoked.ok === true,
          'B19. an app password already held keeps the page; a new one ' +
          'is refused and revoke still works',
          JSON.stringify(second.errors || second));
        config.clearOverride('appPasswords.enabled');
      }

      const realmName = ('PO' + stamp + '.TEST').toUpperCase();
      const named = set('krb5.realm', realmName);
      t.check(named.ok === true, 'B20. the realm can carry its own ' +
        'Kerberos name', (named.errors || []).join(' '));
      if (named.ok) {
        const on = set('krb5.enabled', true);
        t.check(on.ok === true &&
          at(Offers.decide({}), 'pages', 'kerberos') === true,
          'B21. Kerberos on, after a name of its own, shows the page',
          (on.errors || []).join(' '));
      }
      // The seed is a written false. clearOverride drops it and the service
      // default, which is on, shows through. Setting the switch off is what
      // hides the page.
      const off = set('krb5.enabled', false);
      t.check(off.ok === true &&
        at(Offers.decide({}), 'pages', 'kerberos') === false,
        'B22. the switch off hides Kerberos again',
        (off.errors || []).join(' '));

      set('oid4vp.signInSelfIssued', false);
      set('did.personPublishing', false);
      t.check(at(Offers.decide({}), 'pages', 'agentSupervision') === false &&
        at(Offers.decide({ supervisor: true }), 'pages',
           'agentSupervision') === true,
      'D. agent supervision is offered to a supervisor and to nobody else ' +
      '(#3271)');
      t.check(at(Offers.decide({}), 'pages', 'selfIssued') === false &&
        at(Offers.decide({ selfIssued: true }), 'pages', 'selfIssued') ===
          true,
        'B23. self-issued stays while a subject or a published DID is held');
      set('oid4vp.signInSelfIssued', true);
      t.check(at(Offers.decide({}), 'pages', 'selfIssued') === true,
        'B24. the sign-in switch shows the page on its own');
      config.clearOverride('oid4vp.signInSelfIssued');
      set('did.personPublishing', true);
      t.check(at(Offers.decide({}), 'pages', 'selfIssued') === true,
        'B25. publishing a did:web shows the page on its own');
      config.clearOverride('did.personPublishing');

      const any = Offers.decide({});
      t.check(any.pages.tokensAndKeys === (any.tabs.hardware ||
        any.tabs.oath || any.tabs.yubiotp || any.tabs.piv ||
        any.tabs.ssh || any.tabs.openpgp),
        'B26. Tokens and keys stays while any of its tabs does');
      set('openpgp.offered', false);
      const mailOn = !!authnPolicy.mailUsable();
      const pgpCat = Offers.decide({});
      t.check(pgpCat.cards.openpgpEnrol === false &&
        pgpCat.tabs.openpgp === mailOn &&
        Offers.decide({ openpgp: true }).tabs.openpgp === true &&
        Offers.decide({ smime: true }).tabs.openpgp === true,
        'B27. OpenPGP enrolment follows the switch; the tab stays for ' +
        'mail, a key, or S/MIME',
        'mail=' + mailOn + ' tab=' + pgpCat.tabs.openpgp);
      set('pki.sshUserCaOffered', false);
      t.check(Offers.decide({ hardware: true, piv: true, openpgp: true,
        smime: true }).tabs.ssh === false,
        'B28. an SSH certificate already issued does not keep the tab');

      const saved = authnPolicy.save('default', Object.assign({},
        authnPolicy.DEFAULTS,
        { hotpSecondFactor: true, yubicoOtpSecondFactor: true }));
      policySaved = true;
      t.check(saved.ok === true, 'B29. the authentication policy can offer ' +
        'HOTP and YubiOTP', JSON.stringify(saved.errors || saved));
      if (saved.ok) {
        set('yubiotp.offered', true);
        const offered = Offers.decide({});
        t.check(offered.tabs.oath === true && offered.cards.hotp === true &&
          offered.tabs.yubiotp === true &&
          offered.cards.yubiotpEnrol === true,
          'B30. HOTP and YubiOTP tabs follow the policy, and YubiOTP also ' +
          'its own switch');
        authnPolicy.save('default',
          Object.assign({}, authnPolicy.DEFAULTS));
        config.clearOverride('yubiotp.offered');
        const kept = Offers.decide({ hotp: true, yubiotp: true });
        t.check(kept.tabs.oath === true && kept.cards.hotp === true &&
          kept.tabs.yubiotp === true && kept.cards.yubiotpEnrol === false,
          'B31. a HOTP token or a YubiKey already held keeps its tab, ' +
          'not YubiOTP enrolment');
      }

      // --- C. the account API refuses a new enrolment ---------------------
      set('oid4vci.enabled', false);
      const walletView = await call(function () {
        return wallet.view({}, { username: user, sub: caller.sub }, 1);
      });
      const walletOffer = await call(function () {
        return wallet.offer(ctx, {}, {}, caller, {});
      });
      const walletRemove = await call(function () {
        return wallet.remove(ctx, {}, {}, caller, { id: 'none' });
      });
      t.check(!walletView.threw && walletView.enabled === false &&
        walletOffer.code === 'STS-PORTAL-0639' &&
        walletOffer.status === HttpStatus.FORBIDDEN && !walletOffer.body.view &&
        walletRemove.code === 'STS-PORTAL-0639',
        'C1. wallet off is enabled false, and offer and remove are refused',
        walletView.threw || walletOffer.code);
      config.clearOverride('oid4vci.enabled');
      const why = wallet.subjectDisagreement(caller);
      if (why) {
        const mismatch = await call(function () {
          return wallet.offer(ctx, {}, {}, caller, {});
        });
        t.check(mismatch.code === 'STS-PORTAL-0617',
          'C2. wallet on still refuses a subject that is not this person',
          mismatch.code || mismatch.threw);
      } else {
        t.check(false, 'C2. a mismatched subject is a disagreement');
      }

      set('delegation.enabled', false);
      const delegateView = delegate.view(user);
      const namedOff = await call(function () {
        return delegate.change(ctx, {}, caller,
          { action: 'set', delegate: 'uid=bob' });
      });
      const searched = await call(function () {
        return delegate.search(ctx, {}, {}, caller, { q: 'bob' });
      });
      t.check(delegateView.enabled === false &&
        namedOff.code === 'STS-PORTAL-0639' &&
        searched.code === 'STS-PORTAL-0639' && !namedOff.body.view,
        'C3. delegation off hides the forms and refuses set and search');
      config.clearOverride('delegation.enabled');
      const short = await call(function () {
        return delegate.search(ctx, {}, {}, caller, { q: 'a' });
      });
      t.check(delegate.view(user).enabled === true &&
        short.code === 'STS-PORTAL-0620',
        'C4. delegation on still refuses a one-character search',
        short.code || short.threw);

      set('piv.offered', false);
      const enrol = await call(function () {
        return tokens.act(ctx, {}, {}, caller, { action: 'enrol-piv' });
      });
      const attach = await call(function () {
        return tokens.act(ctx, {}, {}, caller, { action: 'attach-key' });
      });
      const recover = await call(function () {
        return tokens.act(ctx, {}, {}, caller, { action: 'recover-key' });
      });
      t.check(at(Offers.decide({ piv: true }), 'tabs', 'piv') === true &&
        enrol.code === 'STS-PORTAL-0639' &&
        attach.code === 'STS-PORTAL-0639' &&
        !recover.threw && recover.code !== 'STS-PORTAL-0639' &&
        !enrol.body.view,
        'C5. PIV off refuses enrolment and attach, keeps recover, and ' +
        'keeps the tab while a certificate is held',
        (recover.threw || recover.code || ''));
      config.clearOverride('piv.offered');

      set('hardwareTokens.offered', false);
      t.check(at(Offers.decide({}), 'tabs', 'hardware') === false,
        'C6. hardware tokens off hides the tab when none is held');
      const recorded = hardware.recordAttested({
        username: user, vendor: 'Yubico AB', serial: 'po-' + stamp,
        credential: { kind: 'fido', ref: 'cred-' + stamp },
        evidence: { source: 'fido-enterprise-attestation' } });
      t.check(recorded.ok === true, 'C7. an attested token can be recorded',
        JSON.stringify(recorded.errors || recorded));
      if (recorded.ok) {
        const withToken = await Offers.forPerson(user);
        const lost = await call(function () {
          return tokens.act(ctx, {}, {}, caller,
            { action: 'lost', key: recorded.token.key });
        });
        t.check(withToken.tabs.hardware === true && !lost.threw &&
          lost.code !== 'STS-PORTAL-0639',
          'C8. a token already held keeps the tab, and reporting it lost ' +
          'is not the offer refusal',
          lost.threw || lost.code || String(lost.status));
      }
      config.clearOverride('hardwareTokens.offered');

      set('pki.personSelfService', false);
      set('pki.sshUserCaOffered', false);
      const selfOff = await call(function () {
        return issue.handler({}, {}, caller, { body: {} });
      });
      t.check(selfOff.code === 'STS-PKI-0293',
        'C9. person self-service off is still STS-PKI-0293 when the SSH ' +
        'offer is off too', selfOff.code || selfOff.threw);
      config.clearOverride('pki.personSelfService');
      const sshOff = await call(function () {
        return issue.handler({}, {}, caller, { body: {} });
      });
      t.check(sshOff.code === 'STS-PORTAL-0639' && sshOff
        .status === HttpStatus.FORBIDDEN &&
        !sshOff.body.view,
        'C10. SSH user certificates off refuses a new certificate',
        sshOff.code || sshOff.threw);
      config.clearOverride('pki.sshUserCaOffered');

      const challenge = await call(function () {
        return openpgp.act(ctx, {}, {}, caller, { action: 'challenge' });
      });
      const removed = await call(function () {
        return openpgp.act(ctx, {}, {}, caller, { action: 'remove' });
      });
      t.check(challenge.code === 'STS-PORTAL-0639' &&
        !challenge.body.view && !removed.threw &&
        removed.code !== 'STS-PORTAL-0639',
        'C11. OpenPGP off refuses a challenge and still accepts remove',
        (challenge.code || challenge.threw) + ' / ' +
        (removed.code || removed.threw || removed.status));
      config.clearOverride('openpgp.offered');

      const linkOff = await call(function () {
        return claims.act(ctx, {}, {}, caller,
          { action: 'link', id: 'missing' });
      });
      t.check(claims.view(user).enabled === false &&
        linkOff.code === 'STS-PORTAL-0639',
        'C12. no claims provider means a new link is refused',
        linkOff.code || linkOff.threw);
      providerId = 'p' + stamp;
      const issuer = 'https://claims-' + stamp + '.example';
      const stored = providers.save({
        id: providerId, issuer: issuer,
        authorizationEndpoint: issuer + '/authorize',
        tokenEndpoint: issuer + '/token',
        claimsEndpoint: issuer + '/userinfo',
        jwksUri: issuer + '/jwks', clientId: 'portal-offers',
        authMethod: 'client_secret_basic', scope: 'openid',
        claims: ['credit_score'], delivery: 'aggregated'
      }, 's3cret');
      t.check(stored === '', 'C13. a claims provider can be registered',
        String(stored));
      if (stored === '') {
        set('oauth2.claimsAggregation', true);
        const started = await call(function () {
          return claims.act(ctx, {}, {}, caller,
            { action: 'link', id: providerId });
        });
        t.check(claims.view(user).enabled === true &&
          started.code === 'STS-PORTAL-0301',
          'C14. a provider and the switch on reach the sign-in check, ' +
          'not the offer refusal', started.code || started.threw);
        set('oauth2.claimsAggregation', false);
        const blocked = await call(function () {
          return claims.act(ctx, {}, {}, caller,
            { action: 'link', id: providerId });
        });
        const unlinked = await call(function () {
          return claims.act(ctx, {}, {}, caller,
            { action: 'unlink', id: providerId });
        });
        t.check(claims.view(user).enabled === false &&
          blocked.code === 'STS-PORTAL-0639' &&
          unlinked.code === 'STS-PORTAL-0094',
          'C15. the switch off refuses a new link and unlink stays the ' +
          'no-link refusal',
          (blocked.code || '') + ' / ' + (unlinked.code || unlinked.threw));
        // THE PROVIDER'S CALLBACK FOLLOWS THE SAME OFFER (#2486): a link
        // started before the switch went off is not finished either. The
        // callback is driven directly, with a response that records what
        // it was told, and a base so no request header is needed.
        const backed = new claimsMod.PortalClaimSources(Object.assign({},
          claimsMod.PortalClaimSources.defaultDeps(), {
            baseUrlOf: function () {
              return 'https://portal-offers.example';
            } }));
        const answer = function () {
          const res = { headers: {}, cookies: [], statusCode: 0,
            ended: false };
          res.status = function (n) {
            res.statusCode = n;
            return res;
          };
          res.set = function (name, value) {
            res.headers[String(name).toLowerCase()] = value;
            return res;
          };
          res.append = function (name, value) {
            if (String(name).toLowerCase() === 'set-cookie') {
              res.cookies.push(String(value));
            }
            return res;
          };
          res.end = function () {
            res.ended = true;
            res.headersSent = true;
            return res;
          };
          return res;
        };
        const request = { method: 'GET', headers: {},
          query: { code: 'c' + stamp, state: 's' + stamp },
          originalUrl: '/portal/claim-sources/callback' };
        const offRes = answer();
        const offThrew = await call(function () {
          return backed.callback(request, offRes);
        });
        const offWhere = String(offRes.headers.location || '');
        t.check(!(offThrew && offThrew.threw) &&
          errorCodes.codeOf(offRes) === 'STS-PORTAL-0639' &&
          offRes.statusCode === HttpStatus.SEE_OTHER &&
          offWhere.indexOf('/portal/claim-sources?problem=') > 0 &&
          offRes.cookies.length === 1 &&
          /Max-Age=0/.test(offRes.cookies[0]),
          'C15b. the switch off refuses the provider callback too, back ' +
          'to the page with the binding cookie spent',
          errorCodes.codeOf(offRes) + ' ' + offRes.statusCode + ' ' +
          offWhere + ' ' + offRes.cookies.join(' | '));
        set('oauth2.claimsAggregation', true);
        const onRes = answer();
        await call(function () {
          return backed.callback(request, onRes);
        });
        t.check(errorCodes.codeOf(onRes) !== '' &&
          errorCodes.codeOf(onRes) !== 'STS-PORTAL-0639',
          'C15c. with the switch on the callback passes the offer and ' +
          'refuses an unknown link on its own terms',
          errorCodes.codeOf(onRes));
        set('oauth2.claimsAggregation', false);
      }

      set('profilePhoto.selfService', false);
      const own = photo.setOwn({}, user, Buffer.from('no'));
      t.check(at(Offers.decide({}), 'cards', 'photoUpload') === false &&
        own.code === 'STS-PORTAL-0634' && own.status === HttpStatus.FORBIDDEN,
        'C16. photo self-service off hides the card and refuses the upload',
        own.code);
      config.clearOverride('profilePhoto.selfService');
    });
  } finally {
    try {
      await realms.run(made.realm, async function () {
        touched.forEach(function (key) {
          config.clearOverride(key);
        });
        if (probeProviderId) {
          try {
            providers.remove(probeProviderId);
          } catch (e) {
            log.debug("Caught in run(): " + ((e && e.message) || e));
          }
        }
        if (providerId) {
          try {
            providers.remove(providerId);
          } catch (e) {
            log.debug("Caught in run(): " + ((e && e.message) || e));
          }
        }
        if (policySaved) {
          try {
            authnPolicy.save('default',
              Object.assign({}, authnPolicy.DEFAULTS));
          } catch (e) {
            log.debug("Caught in run(): " + ((e && e.message) || e));
          }
        }
      });
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
    realms.remove(id);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'portal_offers',
  describe: 'user-portal pages, tabs and enrolment follow each protocol ' +
    'switch, a held credential can still be removed, and each column ' +
    'page can be shown and hidden (#2446, #2452, #2486)',
  run: run
};
