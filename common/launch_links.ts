// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: common/launch_links.ts
//
// ---------------------------------------------------------------------------
// WHERE AN IDENTITY-PROVIDER-INITIATED SIGN-IN STARTS (#426, #713).
//
// One link per application, `{realm base}/launch/{app}[?protocol=…]`, is the
// same URL in three places: the user portal's Sign in link, the top of each
// protocol sub-tab of the application in the console (and the management
// API's view of it), and anywhere an operator pastes it — a bookmark, an
// intranet page, an email. `launch/launch.ts` answers it; this library is
// what all three of those readers and that route share, so the URL the
// console shows and the URL the door answers cannot drift apart.
//
// **A LIBRARY, NOT A ROUTE MODULE.** It registers nothing and requires only
// `applications`, `config` and `realms`, so the account API (8a-acct) and
// the management API (19) may require it although the door itself is
// registered near the end of the stack (23a-launch): a require of it moves
// no route and closes no cycle.
//
// FOUR PROTOCOLS, and each has its own endpoint the door hands the browser
// to — the door decides WHICH and checks the switch, the endpoint does the
// sign-in exactly as it does for a link that names it directly, so the
// session, its risk, the issuance policy, `session-presented` and the record
// of the relying party on the session are the protocol's own:
//
//   saml2   /saml2/unsolicited/{sp}                       (#711)
//   saml11  /saml11/sso/{rp}?providerId=…[&TARGET=…]      (#711)
//   wsfed   /wsfed/initiate/{rp}[?wctx=…]                 (#712)
//   oidc    the client's initiate_login_uri, OpenID Connect Core section 4
//
// OPENID CONNECT IS THE ONE WITH NO ENDPOINT HERE: section 4 hands the
// browser to the CLIENT, which starts an ordinary authorization request. So
// the door records the launch on the session (`noteLaunch()`), and a client
// whose own start is turned off (`oauth2.spInitiatedSso`) is answered at
// /oauth2/authorize only within `oauth2.launchWindowS` of one
// (`launchIsFresh()`, `takeLaunch()`).
// ---------------------------------------------------------------------------

import applications = require('./applications');
import config = require('./config');
import helpers = require('./helpers');
import Classes = require('./domain_classes');

type Json = any;

// THE FOUR PROTOCOLS, each with the families an entry must be declared or
// recorded for, the setting (and so, through settingFor(), the attribute)
// that turns identity-provider-initiated sign-in on, and the attribute whose
// absence makes a link that cannot work.
const PROTOCOLS: Json[] = [
  { id: 'saml2', label: 'SAML 2.0', families: ['saml2'],
    setting: 'saml2.idpInitiatedSso', attribute: 'saml2IdpInitiatedSso',
    needs: 'samlAssertionConsumerService' },
  { id: 'saml11', label: 'SAML 1.1', families: ['saml11'],
    setting: 'saml11.idpInitiatedSso', attribute: 'saml11IdpInitiatedSso',
    needs: 'samlAssertionConsumerService' },
  { id: 'wsfed', label: 'WS-Federation', families: ['wsfed'],
    setting: 'wsfed.idpInitiatedSso', attribute: 'wsfedIdpInitiatedSso',
    needs: 'wsfedReplyUrl' },
  { id: 'oidc', label: 'OpenID Connect', families: ['oidc', 'oauth2'],
    setting: 'oauth2.thirdPartyInitiatedLogin',
    attribute: 'oauthThirdPartyInitiatedLogin',
    needs: 'oauthInitiateLoginUri' }
];

/**
 * Identity-provider-initiated sign-in links: which protocols an application
 * can be launched in, the one URL per protocol, where the door sends the
 * browser, and the launch record OpenID Connect's half needs.
 *
 * A static utility class; it holds no state.
 */
class LaunchLinks {
  /**
   * The four protocols a launch can start, in drawing order.
   *
   * @returns a copy of the table
   */
  static protocols(): Json[] {
    helpers.log.debug("Entering LaunchLinks.protocols().");
    helpers.log.debug("Leaving LaunchLinks.protocols().");
    return PROTOCOLS.map(function (row) {
      return Object.assign({}, row);
    });
  }

  /**
   * One protocol's row, or null.
   *
   * @param id - `saml2`, `saml11`, `wsfed` or `oidc`
   * @returns the row
   */
  static protocol(id: string): Json {
    helpers.log.debug("Entering LaunchLinks.protocol(). " + id);
    const row = PROTOCOLS.filter(function (one) {
      return one.id === id;
    })[0] || null;
    helpers.log.debug("Leaving LaunchLinks.protocol().");
    return row;
  }

  // AN ENTRY IS LAUNCHABLE IN A PROTOCOL IT IS DECLARED OR RECORDED FOR —
  // the two lists the portal already counts a sign-in destination by. An
  // OAuth 2.0 client that never asked for OpenID Connect counts for `oidc`
  // only once it has an initiate_login_uri: a resource server or a machine
  // client is an OAuth client too, and a launch it can never answer would
  // be a dead link on every one of their sub-tabs.
  /**
   * The protocols an application can be launched in.
   *
   * @param view - an `applications.get()` view
   * @returns the protocol rows
   */
  static protocolsOf(view: Json): Json[] {
    helpers.log.debug("Entering LaunchLinks.protocolsOf().");
    const holder = view || {};
    const families = (holder.allowedProtocols || [])
      .concat(holder.recordedProtocols || []);
    const found = PROTOCOLS.filter(function (row) {
      if (row.id === 'oidc' && families.indexOf('oidc') < 0) {
        return families.indexOf('oauth2') >= 0 &&
               !!applications.initiateLoginUriOf(holder);
      }
      return row.families.some(function (family: string) {
        return families.indexOf(family) >= 0;
      });
    });
    helpers.log.debug("Leaving LaunchLinks.protocolsOf(). " + found.length);
    return found;
  }

  /**
   * Whether identity-provider-initiated sign-in is on for an application in a
   * protocol: its entry's attribute, else the realm's setting.
   *
   * @param identifier - the application's registry identifier
   * @param protocol - the protocol id
   * @returns true when it is on
   */
  static enabled(identifier: string, protocol: string): boolean {
    helpers.log.debug("Entering LaunchLinks.enabled(). " + protocol);
    const row = LaunchLinks.protocol(protocol);
    const on = !!row &&
      applications.settingFor(identifier, row.setting, config) === true;
    helpers.log.debug("Leaving LaunchLinks.enabled(). " + on);
    return on;
  }

  // WHAT A LINK CANNOT WORK WITHOUT: somewhere to send the answer. Asked of
  // the REGISTERED addresses (returnAddressesOf()), because in product an
  // address a development request merely recorded is refused at the
  // endpoint (and at WS-Federation's in every mode); SAML 2.0 consumed
  // metadata counts as registering an assertion consumer service, which the
  // endpoint reads first.
  /**
   * The attributes a launch in a protocol is missing, or an empty list.
   *
   * @param view - an `applications.get()` view
   * @param protocol - the protocol id
   * @returns the attribute names
   */
  static missingOf(view: Json, protocol: string): string[] {
    helpers.log.debug("Entering LaunchLinks.missingOf(). " + protocol);
    const row = LaunchLinks.protocol(protocol);
    const fields = (view && view.fields) || {};
    let missing: string[] = [];
    if (!row) {
      missing = [];
    } else if (protocol === 'oidc') {
      missing = applications.initiateLoginUriOf(view) ? [] : [row.needs];
    } else {
      let known = applications.returnAddressesOf(fields, row.needs)
        .registered;
      // WS-Federation's door posts only to a reply address an operator put
      // there, never an observed one, in EVERY mode (wsfed.ts,
      // registeredReplyOf()); asked the same way here, so a development
      // card does not offer a link the door then refuses (STS-WSFED-0027).
      if (protocol === 'wsfed') {
        const observed = applications.observedReturnAddresses(fields)
          .filter(function (one: Json) {
            return one.attribute === row.needs;
          }).map(function (one: Json) {
            return one.value;
          });
        known = known.filter(function (one: string) {
          return observed.indexOf(one) < 0;
        });
      }
      const metadata = protocol !== 'wsfed' &&
        (!!fields.samlSpMetadata || !!fields.samlSpMetadataUrl);
      missing = known.length || metadata ? [] : [row.needs];
    }
    helpers.log.debug("Leaving LaunchLinks.missingOf(). " + missing.length);
    return missing;
  }

  /**
   * The one launch URL for an application in a protocol.
   *
   * @param base - this realm's base URL (`helpers.baseUrlOf()`)
   * @param identifier - the application's registry identifier
   * @param protocol - the protocol id, or '' for the door to choose
   * @returns the URL
   */
  static launchUrl(base: string, identifier: string,
                   protocol: string): string {
    helpers.log.debug("Entering LaunchLinks.launchUrl().");
    // THE DOOR IS THE SIGN-IN SERVICE'S (`hosted_applications.js`), and the
    // portal and the console that draw this link may be on other listeners
    // (#472): the link is built where `authn` is advertised.
    const url = helpers.rebaseTo(String(base || ''), 'authn') + '/launch/' +
      encodeURIComponent(String(identifier || '')) +
      (protocol ? '?protocol=' + encodeURIComponent(protocol) : '');
    helpers.log.debug("Leaving LaunchLinks.launchUrl().");
    return url;
  }

  // WHERE THE DOOR SENDS THE BROWSER for the three protocols that have an
  // endpoint here. `target` is each protocol's own word for "where to land
  // afterwards": RelayState, TARGET, wctx — passed byte for byte, as each
  // endpoint passes it on.
  /**
   * The protocol endpoint an identity-provider-initiated sign-in starts at,
   * or '' for OpenID Connect, whose start is at the client.
   *
   * @param base - this realm's base URL
   * @param view - an `applications.get()` view
   * @param protocol - the protocol id
   * @param target - where to land afterwards, or ''
   * @returns the URL
   */
  //
  // `fresh` (#1072): the link asks for a fresh sign-in — the portal's "Sign
  // in again", so a person may choose dynamic roles for this application —
  // in each protocol's own word: `forceAuthn=true` for the two SAML
  // endpoints (an AuthnRequest's ForceAuthn), `wfresh=0` for WS-Federation
  // (section 13.2.1). OpenID Connect's is `thirdPartyLoginUrl()`'s.
  static endpointUrl(base: string, view: Json, protocol: string,
                     target: string, fresh?: boolean): string {
    helpers.log.debug("Entering LaunchLinks.endpointUrl(). " + protocol);
    const fields = (view && view.fields) || {};
    const identifier = String((view && view.identifier) || '');
    // The first of each list is the identifier, read through the protocol's
    // concept (#1579).
    const first = function (values: string[] | undefined): string {
      return String((values || [])[0] || '');
    };
    const there = String(target || '');
    // EACH ENDPOINT IS ITS PROTOCOL'S APPLICATION'S (#472), which need not
    // be on the listener the door answered on: the URL is built where that
    // application is advertised.
    let url = '';
    switch (protocol) {
      case 'saml2': {
        const sp = first(Classes.SamlServiceProvider.fromEntry(fields)
          .entityIds) || identifier;
        url = helpers.rebaseTo(base, 'saml2') + '/saml2/unsolicited/' +
          encodeURIComponent(sp) +
          (there ? '?target=' + encodeURIComponent(there) : '') +
          (fresh ? (there ? '&' : '?') + 'forceAuthn=true' : '');
        break;
      }
      case 'saml11': {
        const rp = first(Classes.SamlServiceProvider.fromEntry(fields)
          .entityIds) || identifier;
        url = helpers.rebaseTo(base, 'saml11') + '/saml11/sso/' +
          encodeURIComponent(rp) +
          '?providerId=' + encodeURIComponent(rp) +
          (there ? '&TARGET=' + encodeURIComponent(there) : '') +
          (fresh ? '&forceAuthn=true' : '');
        break;
      }
      case 'wsfed': {
        const realm = first(Classes.WsFederationRelyingParty.fromEntry(fields)
          .realms) || identifier;
        url = helpers.rebaseTo(base, 'ws-federation') + '/wsfed/initiate/' +
          encodeURIComponent(realm) +
          (there ? '?wctx=' + encodeURIComponent(there) : '') +
          (fresh ? (there ? '&' : '?') + 'wfresh=0' : '');
        break;
      }
    }
    helpers.log.debug("Leaving LaunchLinks.endpointUrl().");
    return url;
  }

  // WHERE AN OPENID CONNECT LAUNCH MAY SAY TO LAND (rcbj on #714,
  // 2026-10-19): `target_link_uri` only ever names an address the client's
  // entry REGISTERED — its `oauthRedirectUri` values, its
  // `oauthInitiateLoginUri` and its `appHomePageUrl` — https only (Core
  // section 4). Never an OBSERVED one, in EVERY mode: not
  // `appRedirectUriObserved`, and not an `oauthRedirectUri` value that
  // `appReturnAddressObserved` marks as a development sighting. This is
  // missingOf()'s WS-Federation arrangement, for the reason /wsfed/initiate
  // refuses a caller's wreply: a link anybody can build must not be able to
  // name where the client sends the person next.
  /**
   * The https addresses a launch of this client may name as its target.
   *
   * @param view - an `applications.get()` view
   * @returns the registered addresses, as the entry holds them
   */
  static registeredTargetsOf(view: Json): string[] {
    helpers.log.debug("Entering LaunchLinks.registeredTargetsOf().");
    const fields = (view && view.fields) || {};
    const held = fields.oauthRedirectUri;
    const redirects = (Array.isArray(held) ? held : (held ? [held] : []))
      .map(function (one: Json) {
        return String(one || '').trim();
      });
    const observed = applications.observedReturnAddresses(fields)
      .filter(function (one: Json) {
        return one.attribute === 'oauthRedirectUri';
      }).map(function (one: Json) {
        return one.value;
      });
    const out: string[] = [];
    redirects.filter(function (one: string) {
      return observed.indexOf(one) < 0;
    }).concat([applications.initiateLoginUriOf(view),
               applications.homePageOf(view)])
      .forEach(function (one: string) {
        if (/^https:\/\//i.test(one) && out.indexOf(one) < 0) {
          out.push(one);
        }
      });
    helpers.log.debug("Leaving LaunchLinks.registeredTargetsOf(). " +
                      out.length);
    return out;
  }

  // EXACT MATCH, after each side is parsed as a URL — so `HTTPS://Host/a`
  // and `https://host/a` are one address — and nothing looser: no prefix,
  // no origin, no path extension.
  /**
   * The registered address a target names, or '' when it names none.
   *
   * @param view - an `applications.get()` view
   * @param target - the link's `target`
   * @returns the entry's own spelling of the address, or ''
   */
  static registeredTarget(view: Json, target: string): string {
    helpers.log.debug("Entering LaunchLinks.registeredTarget().");
    const parse = function (text: string): string {
      try {
        return new URL(String(text || '')).href;
      } catch (e) {
        helpers.log.debug("Caught in LaunchLinks.registeredTarget(): " +
                          ((e && e.message) || e));
        // Not a URL, so not one of the registered addresses either.
        return '';
      }
    };
    const asked = parse(target);
    const found = !asked ? '' : (LaunchLinks.registeredTargetsOf(view)
      .filter(function (one: string) {
        return parse(one) === asked;
      })[0] || '');
    helpers.log.debug("Leaving LaunchLinks.registeredTarget(). " +
                      (found ? 'Registered.' : 'Not registered.'));
    return found;
  }

  // OPENID CONNECT CORE SECTION 4: a GET at the client's initiate_login_uri
  // with `iss` (this realm's issuer), `login_hint` (the person, who chose to
  // click) and `target_link_uri` (https only — section 4 says the client
  // MUST verify it, and an http one is a link nobody should be sent on), and
  // OpenID Connect Enterprise Extensions section 4's `tenant` and
  // `domain_hint` (#148). It was the portal's own until #426.
  /**
   * The section 4 address for a client, or ''.
   *
   * @param initiate - the client's initiate_login_uri
   * @param o - `{ issuer, username, tenant, domain, target }`
   * @returns the URL, or '' when there is no initiate_login_uri or issuer
   */
  static thirdPartyLoginUrl(initiate: string, o: Json): string {
    helpers.log.debug("Entering LaunchLinks.thirdPartyLoginUrl().");
    const given = o || {};
    if (!initiate || !given.issuer) {
      helpers.log.debug("Leaving LaunchLinks.thirdPartyLoginUrl(). None.");
      return '';
    }
    const url = new URL(initiate);
    url.searchParams.set('iss', String(given.issuer));
    if (given.username) {
      url.searchParams.set('login_hint', String(given.username));
    }
    if (given.tenant) {
      url.searchParams.set('tenant', String(given.tenant));
    }
    if (given.domain) {
      url.searchParams.set('domain_hint', String(given.domain));
    }
    if (/^https:\/\//i.test(String(given.target || ''))) {
      url.searchParams.set('target_link_uri', String(given.target));
    }
    // `prompt=login` (#1072, rcbj's decision 4): the portal's "Sign in
    // again", passed for the client to forward on its authorization
    // request. OpenID Connect Core section 4 defines no such parameter
    // here, so a client that does not forward it simply signs in as usual.
    if (given.prompt === 'login') {
      url.searchParams.set('prompt', 'login');
    }
    helpers.log.debug("Leaving LaunchLinks.thirdPartyLoginUrl().");
    return url.toString();
  }

  /**
   * Every protocol an application can be launched in, with its URL, whether
   * it is on, what it is missing and the protocol's own endpoint: what the
   * console's sub-tabs and the management API's view draw.
   *
   * @param view - an `applications.get()` view
   * @param base - this realm's base URL
   * @returns `{ <protocol>: { protocol, label, url, enabled, missing,
   *   endpoint } }`
   */
  static linksFor(view: Json, base: string): Json {
    helpers.log.debug("Entering LaunchLinks.linksFor().");
    const out: Json = {};
    if (!view) {
      helpers.log.debug("Leaving LaunchLinks.linksFor(). No application.");
      return out;
    }
    LaunchLinks.protocolsOf(view).forEach(function (row) {
      out[row.id] = {
        protocol: row.id,
        label: row.label,
        url: LaunchLinks.launchUrl(base, view.identifier, row.id),
        enabled: LaunchLinks.enabled(view.identifier, row.id),
        setting: row.setting,
        attribute: row.attribute,
        missing: LaunchLinks.missingOf(view, row.id),
        endpoint: row.id === 'oidc'
          ? applications.initiateLoginUriOf(view)
          : LaunchLinks.endpointUrl(base, view, row.id, '')
      };
    });
    helpers.log.debug("Leaving LaunchLinks.linksFor(). " +
                      Object.keys(out).length);
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE LAUNCH RECORD, OPENID CONNECT'S HALF. On the SESSION, because it is
  // a fact about this browser's sign-on — the session store replicates it
  // to every process with the rest of the session (the caller calls
  // `noteSessionChanged()`), and it ends with the session. Seconds since the
  // epoch, per client_id. A record is TAKEN when the authorization response
  // goes out, not when the request is checked, because a request that sends
  // the person to sign in first comes round a second time and must still
  // count.
  // ---------------------------------------------------------------------------
  /**
   * Records on a session that a client was launched now.
   *
   * @param session - the sign-on session
   * @param clientId - the client launched
   * @param nowS - now, in seconds since the epoch
   */
  static noteLaunch(session: Json, clientId: string, nowS: number): void {
    helpers.log.debug("Entering LaunchLinks.noteLaunch().");
    if (!session || !clientId) {
      helpers.log.debug("Leaving LaunchLinks.noteLaunch(). Nothing to note.");
      return;
    }
    session.launches = Object.assign({}, session.launches || {});
    // A LAUNCH IN THE SECOND OF THE LAST TAKE IS MOVED PAST IT. The merge of
    // two copies treats a launch no later than its take as spent
    // (`takeLaunch()`), so a launch in the same second as the previous take
    // — or a second or two before it, on a node whose clock is behind —
    // would vanish at the next merge. It is moved one second past the take,
    // which shortens its window by at most that much. A launch further in
    // the past than that is recorded as given: it is not this one.
    const at = Math.floor(Number(nowS) || 0);
    const taken = Number((session.launchesTaken || {})[clientId]) || 0;
    session.launches[clientId] = taken && at <= taken && at >= taken - 2
      ? taken + 1 : at;
    helpers.log.debug("Leaving LaunchLinks.noteLaunch().");
  }

  /**
   * Whether a session carries a launch of a client no older than the window.
   *
   * @param session - the sign-on session, or null
   * @param clientId - the client
   * @param nowS - now, in seconds since the epoch
   * @param windowS - how old a launch may be
   * @returns true when there is one
   */
  static launchIsFresh(session: Json, clientId: string, nowS: number,
                       windowS: number): boolean {
    helpers.log.debug("Entering LaunchLinks.launchIsFresh().");
    const at = Number(session && session.launches &&
                      session.launches[clientId]);
    // `>= -3`: `noteLaunch()` places a launch one second past a take up to
    // two seconds later than the clock, so it can be that far ahead.
    const fresh = isFinite(at) && at > 0 && nowS - at >= -3 &&
                  nowS - at <= Number(windowS);
    helpers.log.debug("Leaving LaunchLinks.launchIsFresh(). " + fresh);
    return fresh;
  }

  /**
   * Removes a client's launch from a session.
   *
   * @param session - the sign-on session
   * @param clientId - the client
   * @returns true when there was one to remove
   */
  static takeLaunch(session: Json, clientId: string): boolean {
    helpers.log.debug("Entering LaunchLinks.takeLaunch().");
    if (!session || !session.launches ||
        !Object.prototype.hasOwnProperty.call(session.launches, clientId)) {
      helpers.log.debug("Leaving LaunchLinks.takeLaunch(). None.");
      return false;
    }
    // THE LAUNCH TAKEN IS WRITTEN DOWN, not only removed (run 43936849276).
    // Two nodes' copies of a session are merged (`authn.mergeSessionRows()`),
    // and the merge keeps every launch either copy holds; a copy from before
    // this take would otherwise bring the spent launch back. So the instant
    // of the launch spent stays in `launchesTaken`, and the merge drops a
    // launch no later than it.
    session.launchesTaken = Object.assign({}, session.launchesTaken || {});
    session.launchesTaken[clientId] = Math.max(
      Number(session.launchesTaken[clientId]) || 0,
      Number(session.launches[clientId]) || 0);
    const kept = Object.assign({}, session.launches);
    delete kept[clientId];
    session.launches = kept;
    helpers.log.debug("Leaving LaunchLinks.takeLaunch(). Taken.");
    return true;
  }
}

export = LaunchLinks;
