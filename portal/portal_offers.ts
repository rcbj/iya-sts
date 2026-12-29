// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_offers.ts
//
// ---------------------------------------------------------------------------
// WHICH PAGES, TABS AND CARDS THE USER PORTAL DRAWS (#2446, #2452).
//
// The column is a static list (`portal/web_portal_kit.ts`'s `NAV`) and the
// bundle cannot know a realm's settings or what one person holds. `GET
// /account-api/me` answers this object, and the shell drops a page whose
// `pages` member is false, then a section that has nothing left. A member
// that is absent is drawn, so a caller from before this answer, and a test
// that draws the shell with no `offers`, still gets the whole column.
//
// AN ADMINISTRATOR'S `portalPages.<key>` FALSE HIDES THAT PAGE even when
// the protocol would show it and even when the person holds the credential.
// True does not bring back a page the protocol offer has turned off.
// Hiding the page does not turn the protocol off. A section switch,
// `portalPages.section.<key>`, hides every page of that section the same
// way. Your account has no section switch. Off wins over a page switch
// that is on.
//
// A switch that stops a NEW credential and leaves one already held is the
// page's way of removing it (`webauthn.enabled`'s own words). The page or
// the tab stays while `holdings()` says the person holds one, and the
// enrolment card does not. SSH is the exception the setting states: a
// certificate already issued stays valid, and the tab does not stay for it.
//
// NOTHING HERE REQUIRES `ldap/ldap_server.js` OR A PORTAL PAGE. This module
// is loaded with the account API, which is before the directory, and a
// require of that JavaScript module would register its routes there. Every
// store is required inside the method that reads it, at the request.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');

type Json = any;

const log = helpers.log;

const PIV_PROFILES = ['piv-auth', 'piv-sign', 'piv-key-management',
                      'piv-card-auth'];

/**
 * The portal's offer catalog for one person. A static utility class.
 */
class PortalOffers {
  /**
   * Whether a boolean setting is on. False is off; anything else, including
   * a default the table leaves unset, is on.
   *
   * @param key - the setting
   * @returns whether it is on
   */
  private static on(key: string): boolean {
    log.debug("Entering PortalOffers.on(). " + key);
    const out = require('../common/config').value(key) !== false;
    log.debug("Leaving PortalOffers.on(). " + out);
    return out;
  }

  /**
   * The column section a page belongs to, from the portal's own list.
   * Required here, at the request: this module is loaded with the account
   * API, and the kit registers nothing.
   *
   * @param key - the `offers.pages` member
   * @returns the section key, or '' when the column does not name it
   */
  private static sectionOf(key: string): string {
    log.debug("Entering PortalOffers.sectionOf(). " + key);
    const kit = require('./web_portal_kit');
    const shell = require('./web_portal_shell');
    const tabs = require('./web_agent_tabs');
    let found = '';
    // A tab of Agents is of the section that lists Agents.
    if (tabs.TABS.some((one: Json): boolean => one.key === key)) {
      key = shell.offerKeyOf(tabs.HOME);
    }
    (kit.NAV || []).forEach(function (section: Json): void {
      (section.items || []).forEach(function (item: Json): void {
        if (shell.offerKeyOf(item.path) === key) {
          found = String(section.key || '');
        }
      });
    });
    log.debug("Leaving PortalOffers.sectionOf(). " + found);
    return found;
  }

  /**
   * Whether the portal may show a page. The protocol offer is ANDed with
   * the administrator's `portalPages.<key>` switch and, except for Your
   * account, with that section's switch (#2452). Off hides the page even
   * when the person holds the credential and even when the page switch is
   * on. On does not bring a page back that the protocol offer has already
   * turned off. Your account has no section switch.
   *
   * @param key - the `offers.pages` member
   * @param offered - whether the protocol offer would show it
   * @returns whether the page is shown
   */
  private static pageOn(key: string, offered: boolean): boolean {
    log.debug("Entering PortalOffers.pageOn(). " + key);
    const section = PortalOffers.sectionOf(key);
    const sectionShown = section === '' || section === 'account' ||
      PortalOffers.on('portalPages.section.' + section);
    const out = !!offered && sectionShown &&
      PortalOffers.on('portalPages.' + key);
    log.debug("Leaving PortalOffers.pageOn(). " + out);
    return out;
  }

  /**
   * Whether a setting is exactly true. A default of false stays off.
   *
   * @param key - the setting
   * @returns whether it is true
   */
  private static isTrue(key: string): boolean {
    log.debug("Entering PortalOffers.isTrue(). " + key);
    const out = require('../common/config').value(key) === true;
    log.debug("Leaving PortalOffers.isTrue(). " + out);
    return out;
  }

  /**
   * Whether a setting is truthy, as the door that already reads it does.
   *
   * @param key - the setting
   * @returns whether it is truthy
   */
  private static truthy(key: string): boolean {
    log.debug("Entering PortalOffers.truthy(). " + key);
    const out = !!require('../common/config').value(key);
    log.debug("Leaving PortalOffers.truthy(). " + out);
    return out;
  }

  /**
   * Whether the authentication policy allows a mechanism in either role.
   * An incapable role answers false.
   *
   * @param id - the mechanism id
   * @returns whether either role allows it
   */
  private static mechanismOn(id: string): boolean {
    log.debug("Entering PortalOffers.mechanismOn(). " + id);
    const policy = require('../common/authn_policy');
    const out = !!policy.allows(id, 'primary') ||
      !!policy.allows(id, 'second-factor');
    log.debug("Leaving PortalOffers.mechanismOn(). " + out);
    return out;
  }

  /**
   * Whether this realm can send mail.
   *
   * @returns the policy's answer
   */
  private static mailOn(): boolean {
    log.debug("Entering PortalOffers.mailOn().");
    const out = !!require('../common/authn_policy').mailUsable();
    log.debug("Leaving PortalOffers.mailOn(). " + out);
    return out;
  }

  /**
   * How many claims providers this realm has registered.
   *
   * @returns the count, or 0 when the register cannot be read
   */
  private static providerCount(): number {
    log.debug("Entering PortalOffers.providerCount().");
    let n = 0;
    try {
      n = (require('../oauth-oidc/claims_providers').list() || []).length;
    } catch (e) {
      // A register that is not up yet is no provider: the page stays
      // hidden, which is also what a fresh realm answers.
      log.debug("Caught in PortalOffers.providerCount(): " +
                ((e && e.message) || e));
      n = 0;
    }
    log.debug("Leaving PortalOffers.providerCount(). " + n);
    return n;
  }

  /**
   * Whether Add to your wallet is offered.
   *
   * @returns whether `oid4vci.enabled` is on
   */
  static walletOn(): boolean {
    log.debug("Entering PortalOffers.walletOn().");
    const out = PortalOffers.on('oid4vci.enabled');
    log.debug("Leaving PortalOffers.walletOn(). " + out);
    return out;
  }

  /**
   * Whether Who may act for you is offered.
   *
   * @returns whether `delegation.enabled` is on
   */
  static delegationOn(): boolean {
    log.debug("Entering PortalOffers.delegationOn().");
    const out = PortalOffers.on('delegation.enabled');
    log.debug("Leaving PortalOffers.delegationOn(). " + out);
    return out;
  }

  /**
   * Whether a new PIV certificate may be enrolled.
   *
   * @returns whether `piv.offered` is on
   */
  static pivEnrolOn(): boolean {
    log.debug("Entering PortalOffers.pivEnrolOn().");
    const out = PortalOffers.on('piv.offered');
    log.debug("Leaving PortalOffers.pivEnrolOn(). " + out);
    return out;
  }

  /**
   * Whether a person may ask for a new SSH user certificate.
   *
   * @returns whether `pki.sshUserCaOffered` is on
   */
  static sshIssueOn(): boolean {
    log.debug("Entering PortalOffers.sshIssueOn().");
    const out = PortalOffers.on('pki.sshUserCaOffered');
    log.debug("Leaving PortalOffers.sshIssueOn(). " + out);
    return out;
  }

  /**
   * Whether a new OpenPGP key, or a Web Key Directory opt-in, is offered.
   *
   * @returns whether `openpgp.offered` is on
   */
  static openPgpOn(): boolean {
    log.debug("Entering PortalOffers.openPgpOn().");
    const out = PortalOffers.on('openpgp.offered');
    log.debug("Leaving PortalOffers.openPgpOn(). " + out);
    return out;
  }

  /**
   * Whether a new claim-source link may be started: the switch is on and
   * the realm has a provider. Unlink is not this question.
   *
   * @returns whether a link may be started
   */
  static claimsLinkOn(): boolean {
    log.debug("Entering PortalOffers.claimsLinkOn().");
    const out = PortalOffers.on('oauth2.claimsAggregation') &&
      PortalOffers.providerCount() > 0;
    log.debug("Leaving PortalOffers.claimsLinkOn(). " + out);
    return out;
  }

  /**
   * Whether the SCEP card is drawn. Product also needs the opt-in the
   * SCEP route itself requires.
   *
   * @returns whether the card is drawn
   */
  private static scepCard(): boolean {
    log.debug("Entering PortalOffers.scepCard().");
    const out = PortalOffers.on('scep.enabled') &&
      !!require('../common/mode').answersScep();
    log.debug("Leaving PortalOffers.scepCard(). " + out);
    return out;
  }

  /**
   * The credentials the person already holds, each a boolean. A store that
   * cannot be read counts as none: the switch then decides, and a bookmark
   * of the page still reaches the operation that removes one.
   *
   * @param username - the person
   * @returns the holdings
   */
  static async holdings(username: string): Promise<Json> {
    log.debug("Entering PortalOffers.holdings().");
    const name = String(username || '');
    const held: Json = {
      passkey: false, totp: false, recovery: false, hotp: false,
      yubiotp: false, appPassword: false, hardware: false, piv: false,
      openpgp: false, smime: false, selfIssued: false, supervisor: false
    };
    const note = function (where: string, e: Json): void {
      log.debug("Entering note().");
      log.debug("Caught in PortalOffers.holdings(): " + where + ": " +
                ((e && e.message) || e));
      log.debug("Leaving note().");
    };
    try {
      const rules = require('../common/agent_administration');
      const caller = rules.fromPortal({ username: name });
      // Whether they supervise anything: the realm's agents, or a host's
      // (#3523).
      held.supervisor = !rules.decide({ kind: 'agent', id: '', act: 'read',
        caller: caller, relations: rules.supervision(caller, 'agent', ''),
        state: [], preview: true });
    } catch (e) {
      note('supervision', e);
    }
    try {
      const credentials = require('../common/credentials');
      held.passkey = (credentials.keysOf(name) || []).length > 0;
      held.totp = !!credentials.totpOf(name);
      const backup = credentials.backupCodeStatus(name) || {};
      held.recovery = !!backup.present;
      held.hotp = !!credentials.hasHotp(name);
      held.yubiotp = !!credentials.yubiStatusOf(name);
      const apps = credentials.appPasswordsOf(name) || {};
      held.appPassword = (apps.passwords || []).length > 0;
    } catch (e) {
      note('credentials', e);
    }
    try {
      const tokens = await require('../common/hardware_tokens')
        .tokensOf(name);
      held.hardware = (tokens || []).length > 0;
    } catch (e) {
      note('hardware', e);
    }
    try {
      const rows = require('../common/cert_enrollment').enrolledOf({
        kind: 'person', id: name }) || [];
      held.piv = rows.some(function (one: Json): boolean {
        return PIV_PROFILES.indexOf(String(one.profile || '')) >= 0;
      });
    } catch (e) {
      note('piv', e);
    }
    try {
      const person = require('../common/openpgp_keys').person(name);
      if (person) {
        held.openpgp = !!(String(person.key || '') ||
          String(person.classicalKey || ''));
        held.smime = (person.smime || []).some(function (one: Json):
            boolean {
          return !!String(one || '');
        });
      }
    } catch (e) {
      note('openpgp', e);
    }
    try {
      const subjects = require('../oid4vc/siop').list(name) || [];
      held.selfIssued = subjects.length > 0;
    } catch (e) {
      note('siop', e);
    }
    if (!held.selfIssued) {
      try {
        const dids = require('../oid4vc/person_did').list(name) || [];
        held.selfIssued = dids.some(function (one: Json): boolean {
          return one && one.state !== 'deactivated';
        });
      } catch (e) {
        note('personDid', e);
      }
    }
    log.debug("Leaving PortalOffers.holdings().");
    return held;
  }

  /**
   * What the person has under Agents, and how much of it waits for them
   * (#3272). A register that cannot be read says nothing, and its tab is
   * drawn.
   *
   * @param username - the person
   * @param supervisor - whether they are an Agent Supervisor (#3271)
   * @returns `{ agentHosts, agentSponsorships, waiting }`, a member absent
   *   where it could not be read
   */
  static agentsOf(username: string, supervisor?: boolean): Json {
    log.debug("Entering PortalOffers.agentsOf().");
    const name = String(username || '');
    const out: Json = { waiting: {} };
    const read = function (what: string, one: () => void): void {
      log.debug("Entering read(). " + what);
      try {
        one();
      } catch (e) {
        // Not known to be empty, so the tab is drawn: its page says why.
        log.debug("Caught in PortalOffers.agentsOf(): " + what + ": " +
                  ((e && e.message) || e));
        out[what] = true;
      }
      log.debug("Leaving read().");
    };
    if (!name) {
      log.debug("Leaving PortalOffers.agentsOf(). Nobody.");
      return out;
    }
    read('agentApprovals', function (): void {
      out.waiting.agentApprovals = require('./portal_agent_approvals')
        .PortalAgentApprovals.pending(require('../common/agent_approvals')
          .waitingFor(name));
    });
    read('agentHosts', function (): void {
      const keys = require('../common/agent_administration')
        .fromPortal({ username: name }).keys || [];
      out.agentHosts = require('../common/agent_hosts')
        .stewardedBy(keys).length > 0;
    });
    read('agentSponsorships', function (): void {
      const view = require('./portal_agent_sponsorships').view(name, {});
      out.waiting.agentSponsorships = view.paging.total;
      out.agentSponsorships = view.accountable || view.paging.total > 0 ||
        view.deputyPaging.total > 0;
    });
    if (supervisor) {
      read('agentSupervision', function (): void {
        const tab = require('./web_agent_tabs').TABS.find(
          (one: Json): boolean => one.key === 'agentSupervision');
        const person = require('../common/agent_administration')
          .fromPortal({ username: name });
        out.waiting.agentSupervision = tab.waiting({
          waiting: require('./portal_agent_supervision').waiting(person) });
      });
    }
    log.debug("Leaving PortalOffers.agentsOf().");
    return out;
  }

  /**
   * The offer catalog for holdings already known. `forPerson()` reads
   * them; a test passes the ones a certificate or a DID would be.
   *
   * @param held - each credential the person holds, absent meaning none
   * @returns `{ pages, tabs, cards, waiting }`: booleans, and `waiting` a
   *   number for a tab of Agents
   */
  static decide(held?: Json): Json {
    log.debug("Entering PortalOffers.decide().");
    const h = held || {};
    const passkey = PortalOffers.on('webauthn.enabled');
    const hotp = !!require('../common/hotp').offered();
    const yubi = !!require('../common/yubiotp').offered();
    const mail = PortalOffers.mailOn();
    const openpgp = PortalOffers.openPgpOn();
    const gnap = PortalOffers.on('gnap.enabled');
    const ciba = PortalOffers.truthy('oauth2.ciba');
    const authzen = PortalOffers.on('authzen.enabled') &&
      PortalOffers.on('xacml.enabled') &&
      PortalOffers.on('authzen.accessRequests');
    const uma = PortalOffers.isTrue('uma.enabled');
    const tabs = {
      hardware: PortalOffers.on('hardwareTokens.offered') || !!h.hardware,
      oath: hotp || !!h.hotp,
      yubiotp: yubi || !!h.yubiotp,
      piv: PortalOffers.pivEnrolOn() || !!h.piv,
      ssh: PortalOffers.sshIssueOn(),
      openpgp: openpgp || mail || !!h.openpgp || !!h.smime,
      // The other tabs of Agents are for everybody.
      agentHosts: !!h.agentHosts,
      agentSponsorships: !!h.agentSponsorships
    };
    const anyTab = tabs.hardware || tabs.oath || tabs.yubiotp || tabs.piv ||
      tabs.ssh || tabs.openpgp;
    const pages = {
      overview: PortalOffers.pageOn('overview', true),
      applications: PortalOffers.pageOn('applications', true),
      signals: PortalOffers.pageOn('signals',
        PortalOffers.on('ssf.enabled')),
      signIns: PortalOffers.pageOn('signIns',
        PortalOffers.on('risk.assessSignIns')),
      consents: PortalOffers.pageOn('consents', true),
      gnap: PortalOffers.pageOn('gnap', gnap),
      email: PortalOffers.pageOn('email', true),
      pseudonyms: PortalOffers.pageOn('pseudonyms', true),
      claimLanguages: PortalOffers.pageOn('claimLanguages', true),
      // SELF-SERVICE (#1395): the realm's master switch. Each section of
      // the page is the switch product's, which the page's view answers.
      selfService: PortalOffers.pageOn('selfService',
        PortalOffers.isTrue('selfService.enabled')),
      ownedRoles: PortalOffers.pageOn('ownedRoles', true),
      ownedGroups: PortalOffers.pageOn('ownedGroups', true),
      ownedServiceAccounts: PortalOffers.pageOn(
        'ownedServiceAccounts', true),
      ownedApplications: PortalOffers.pageOn('ownedApplications', true),
      shared: PortalOffers.pageOn('shared', uma),
      sharedWithMe: PortalOffers.pageOn('sharedWithMe', uma),
      password: PortalOffers.pageOn('password', true),
      keys: PortalOffers.pageOn('keys', passkey || !!h.passkey),
      tokensAndKeys: PortalOffers.pageOn('tokensAndKeys', anyTab),
      mfa: PortalOffers.pageOn('mfa', true),
      signingKey: PortalOffers.pageOn('signingKey', true),
      certificates: PortalOffers.pageOn('certificates', true),
      appPasswords: PortalOffers.pageOn('appPasswords',
        PortalOffers.on('appPasswords.enabled') || !!h.appPassword),
      kerberos: PortalOffers.pageOn('kerberos',
        PortalOffers.on('krb5.enabled')),
      delegate: PortalOffers.pageOn('delegate',
        PortalOffers.delegationOn()),
      selfIssued: PortalOffers.pageOn('selfIssued',
        PortalOffers.isTrue('oid4vp.signInSelfIssued') ||
        PortalOffers.isTrue('did.personPublishing') || !!h.selfIssued),
      wallet: PortalOffers.pageOn('wallet', PortalOffers.walletOn()),
      devices: PortalOffers.pageOn('devices', true),
      ciba: PortalOffers.pageOn('ciba', ciba || gnap),
      accessRequests: PortalOffers.pageOn('accessRequests', authzen),
      accessRequest: PortalOffers.pageOn('accessRequest', authzen &&
        PortalOffers.isTrue('authzen.accessRequestForm')),
      // AGENT APPROVALS, NOTIFICATIONS AND HOSTS (#3028): shown
      // unless an administrator hides the page. Not CIBA, not AuthZEN.
      agentApprovals: PortalOffers.pageOn('agentApprovals', true),
      agentNotifications: PortalOffers.pageOn('agentNotifications', true),
      agentHosts: PortalOffers.pageOn('agentHosts', true),
      agentDelegations: PortalOffers.pageOn('agentDelegations', true),
      agentSponsorships: PortalOffers.pageOn('agentSponsorships', true),
      // AGENT SUPERVISION (#3271): only for whom the policy lets read it.
      agentSupervision: PortalOffers.pageOn('agentSupervision',
        !!h.supervisor),
      agents: false,
      device: PortalOffers.pageOn('device',
        PortalOffers.truthy('oauth2.deviceAuthorization')),
      claimSources: PortalOffers.pageOn('claimSources',
        PortalOffers.claimsLinkOn()),
      connectedAccounts: PortalOffers.pageOn('connectedAccounts',
        PortalOffers.truthy('federation.enabled'))
    };
    const cards = {
      deviceBound: PortalOffers.isTrue('authn.deviceBoundSessions'),
      risc: PortalOffers.on('risc.enabled'),
      caep: PortalOffers.on('caep.enabled'),
      alfa: uma && PortalOffers.on('xacml.enabled') &&
        PortalOffers.isTrue('uma.ownerAlfaEditing'),
      acme: PortalOffers.on('acme.enabled'),
      est: PortalOffers.on('est.enabled'),
      scep: PortalOffers.scepCard(),
      ciba: ciba,
      gnap: gnap,
      rememberBrowser: PortalOffers.on('devices.browserDevices'),
      photoUpload: PortalOffers.isTrue('profilePhoto.selfService'),
      passkeyEnrol: passkey && (PortalOffers.mechanismOn('passkey') ||
        PortalOffers.mechanismOn('securityKey')),
      totpEnrol: PortalOffers.mechanismOn('totp'),
      recoveryEnrol: PortalOffers.mechanismOn('recoveryCode'),
      hotp: hotp || !!h.hotp,
      yubiotpEnrol: yubi,
      emailFactor: !!require('../common/authn_policy')
        .active('emailCode', 'second-factor') ||
        !!require('../common/authn_policy')
          .active('emailLink', 'second-factor') ||
        !!require('../common/authn_policy').active('emailCode', 'primary') ||
        !!require('../common/authn_policy').active('emailLink', 'primary'),
      appPasswordCreate: PortalOffers.on('appPasswords.enabled'),
      signingKeyGenerate: PortalOffers.on('pki.personSelfService'),
      smime: mail,
      openpgpEnrol: openpgp,
      pivEnrol: PortalOffers.pivEnrolOn()
    };
    pages.agents = PortalOffers.pageOn('agents',
      !!require('./web_agent_tabs').first({ pages: pages, tabs: tabs }));
    log.debug("Leaving PortalOffers.decide().");
    return { pages: pages, tabs: tabs, cards: cards,
             waiting: Object.assign({}, h.waiting) };
  }

  /**
   * The offer catalog for a person, read at the request.
   *
   * @param username - the person
   * @returns `{ pages, tabs, cards, waiting }`
   */
  static async forPerson(username: string): Promise<Json> {
    log.debug("Entering PortalOffers.forPerson().");
    const own = await PortalOffers.holdings(username);
    const held = Object.assign(own,
      PortalOffers.agentsOf(username, own.supervisor));
    const out = PortalOffers.decide(held);
    log.debug("Leaving PortalOffers.forPerson().");
    return out;
  }
}

export = PortalOffers;
