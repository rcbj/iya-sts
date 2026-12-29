// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_users.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → USERS, DRAWN FROM ITS VIEW ALONE (#446, 2026-10-05).
//
// Draws `/admin/users` from the answer of `GET /admin-api/users`: everybody
// this realm knows about, from the directory and from what it has seen,
// filtered by name, protocol and second factor, and paged.
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// It was drawn inside the route of `method:usersListPage` in
// `admin-ui/admin.ts`, which still draws the page until the console's cutover
// by calling this with its view passed through JSON.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import WebMask = require('../common/web_mask');
import SettingsForms = require('./web_settings');
import ApplicationsPage = require('./web_applications');
import GroupsPage = require('./web_groups');
import TokensPage = require('./web_tokens');
import AuditPage = require('./web_audit');
// A person's token and key sub-tabs (#2052), drawn by the central pages'
// own functions with the person fixed.
import HardwareTokensPage = require('./web_hardware_tokens');
import OpenPgpPage = require('./web_openpgp');
import CertSignInEditors = require('./web_cert_sign_in');

type Json = any;

// THE PAGE'S TRANSLATOR, ESCAPING AS THIS PAGE ALWAYS ESCAPED (#539). A
// name, a DN, a reason from the view fills many of these messages, and an
// apostrophe in one was drawn by `kit.esc()` as `&apos;` where the
// translator's escaping writes `&#39;`: the same character in different
// bytes, and the console's browser jobs compare bytes. So a message WITH
// parameters has its `&#39;` written as `&apos;`; no message of this
// page's catalog carries a literal `&#39;` for this to change. Every other
// member is the translator's own, through the prototype, and wrapping a
// wrapped translator changes nothing.
const kitEscaping = function (translator: Json): Json {
  const wrapped = Object.create(translator);
  wrapped.html = function (key: string, params?: Json): string {
    const out = translator.html(key, params);
    return params ? out.replace(/&#39;/g, '&apos;') : out;
  };
  return wrapped;
};

// The application section's sentences, said about a person: who holds the
// private key is the one thing that changes.
// A function of the page's translator since #539, built once per draw.
const personKeySourceSentences = function (t: Json): Json {
  return {
    'issued': t.html('consoleUsers.keySource.issued'),
    'uploaded-realm-ca': t.html('consoleUsers.keySource.uploadedRealmCa'),
    'uploaded-external-ca':
      t.html('consoleUsers.keySource.uploadedExternalCa'),
    // A key the person generated, certified from their own request (#1827's
    // follow-up, phase 3): a remote PEP's assertion key.
    'issued-from-csr': t.html('consoleUsers.keySource.issuedFromCsr'),
    'unrecorded': t.html('consoleUsers.keySource.unrecorded')
  };
};

/**
 * Draws `/admin/users` from the answer of `GET /admin-api/users`: everybody
 * this realm knows about, from the directory and from what it has seen,
 * filtered by name, protocol and second factor, and paged.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
// THE IDENTITY VERIFICATION FORM'S TOOLTIPS (OpenID Connect for Identity
// Assurance 1.0), one per field: the element of `verified_claims` each fills,
// as `identity_assurance.ts`'s `fromForm()` builds it.
// A function of the page's translator since #539, built once per draw.
const idaTips = function (t: Json): Json {
  return {
    framework: t.text('consoleUsers.idaTips.framework'),
    level: t.text('consoleUsers.idaTips.level'),
    time: t.text('consoleUsers.idaTips.time'),
    evidence: t.text('consoleUsers.idaTips.evidence'),
    check: t.text('consoleUsers.idaTips.check'),
    documentType: t.text('consoleUsers.idaTips.documentType'),
    documentNumber: t.text('consoleUsers.idaTips.documentNumber'),
    issuer: t.text('consoleUsers.idaTips.issuer'),
    country: t.text('consoleUsers.idaTips.country'),
    issued: t.text('consoleUsers.idaTips.issued'),
    expires: t.text('consoleUsers.idaTips.expires'),
    recordType: t.text('consoleUsers.idaTips.recordType'),
    recordSource: t.text('consoleUsers.idaTips.recordSource'),
    vouchType: t.text('consoleUsers.idaTips.vouchType'),
    reference: t.text('consoleUsers.idaTips.reference'),
    voucher: t.text('consoleUsers.idaTips.voucher'),
    signatureType: t.text('consoleUsers.idaTips.signatureType'),
    signatureIssuer: t.text('consoleUsers.idaTips.signatureIssuer'),
    serial: t.text('consoleUsers.idaTips.serial'),
    created: t.text('consoleUsers.idaTips.created')
  };
};

// THE DIRECTORY ENTRY TAB'S THREE ONE-ATTRIBUTE FORMS' TOOLTIPS, by the
// action's first word.
// A function of the page's translator since #539, built once per draw.
const entryTips = function (t: Json): Json {
  return {
    set: { attribute: t.text('consoleUsers.entryTips.setAttribute'),
           value: t.text('consoleUsers.entryTips.setValue'),
           button: t.text('consoleUsers.entryTips.setButton') },
    add: { attribute: t.text('consoleUsers.entryTips.addAttribute'),
           value: t.text('consoleUsers.entryTips.addValue'),
           button: t.text('consoleUsers.entryTips.addButton') },
    remove: { attribute: t.text('consoleUsers.entryTips.removeAttribute'),
              value: t.text('consoleUsers.entryTips.removeValue'),
              button: t.text('consoleUsers.entryTips.removeButton') }
  };
};

class UsersPage {
  /**
   * Draws the page's body from its view.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer of the page's management API operation
   * @returns the body as HTML
   */
  static body(ctx, json) {
    // The page's words are its translator's (#539 phase 6); what the view
    // carries — names, protocols, realms — is drawn as it comes.
    const t = kitEscaping(ctx.t);
    const wantedText = json.filter.q || '';
    const wantedProtocol = json.filter.protocol || '';
    const wantedFactor = json.filter.factor || '';
    // #221: service accounts only, or everybody else.
    const wantedKind = json.filter.kind || '';
    const paging = json.paging;
    const shown = json.users;
    const factorCounts = json.factors;
    const filterParams = { q: wantedText, protocol: wantedProtocol,
                           factor: wantedFactor, kind: wantedKind,
                           per: ctx.query.per ? paging.perPage : '' };
    const nav = kit.pageNavPair('/admin/users', filterParams, paging);
    // THE FILTER FORM'S TOOLTIPS, each on its label and its control.
    const tips = {
      q: kit.tip(t.text('consoleUsers.body.tipQ')),
      protocol: kit.tip(t.text('consoleUsers.body.tipProtocol')),
      factor: kit.tip(t.text('consoleUsers.body.tipFactor')),
      kind: kit.tip(t.text('consoleUsers.body.tipKind')),
      per: kit.tip(t.text('consoleUsers.body.tipPer')),
      filter: kit.tip(t.text('consoleUsers.body.tipFilter')),
      create: kit.tip(t.text('consoleUsers.body.tipCreate'))
    };

    // Sessions are counted per user here rather than fetched per row inside the
    // loop: one pass over the session map instead of one per user, and more
    // importantly one definition of "active" for the list and the drill-down
    // both.
    const listView = kit.listViewOf('/admin/users', ctx.query);
    const rows = shown.map(function (row) {
      // The link carries the list AS IT IS BEING VIEWED, which is what lets the
      // trail on the other side come back to this page of this filter rather
      // than to the top of everything. See kit.listViewOf().
      const href = '/admin/users' + kit.queryWith(listView, { user: row.key });
      // Shortened for the same reason the metrics page's Who column is, and the
      // Decentralized Identity endpoints are what made it reach this table too:
      // a did:jwk is a couple of hundred characters of base64url with not one
      // place in it a browser will break a line, so drawn in full it sets this
      // cell's minimum width and pushes every column after it off the card —
      // including the rows of people whose names are three letters long. 40
      // keeps an ordinary DID whole, and shortens a `urn:uuid:` subject (45
      // characters); kit.shortened() puts the rest in the title attribute, so
      // nothing is lost, only hidden. THREE CELLS ARRIVED ON 2026-09-10 WITH
      // THE ROSTER `/admin/mfa` USED TO DRAW: where the row came from, what the
      // person can sign in WITH, and what they are asked for as a SECOND
      // factor. They are here rather than on a page of their own because the
      // question *who holds no second factor* is a question about the people
      // this table already lists, and a second table of the same people would
      // be a second answer to who they are.
      // A SERVICE ACCOUNT IS TAGGED (#221): it is a person, so it is on this
      // list, and the tag is what tells a reader it is a program's account.
      return '<tr><td><a href="' + kit.esc(href) + '">' +
             kit.shortened(row.name, 40) +
        '</a>' + (row.serviceAccount
          ? ' <span class="tag" title="' +
            kit.esc(t.text('consoleUsers.body.serviceAccountTitle')) + '">' +
            t.html('consoleUsers.body.serviceAccount') + '</span>' : '') +
        '</td><td>' +
        UsersPage.sourceCell(t, row, json.registryKeeps) + '</td><td ' +
        'class="' + (row.authenticated ? 'state-valid' : 'state-none') + '">' +
          (row.authenticated ? row.authentications + '&times;' :
           t.html('consoleUsers.body.never')) + '</td><td>' +
           UsersPage.credentialCell(t, row.factors) +
           '</td><td>' +
        UsersPage.secondFactorCell(t, row.factors) + '</td><td>' +
        kit.esc(row.protocols.map(function (f) { return f.protocol; })
          .join(', ') ||
                 '—') + '</td><td>' +
        kit.esc(row.realms.map(function (r) { return r.realm; }).join(', ') ||
                 '—') +
        '</td><td ' +
        'class="num">' + (row.liveSessions == null ? '—'
          : row.liveSessions) + '</td>' +
        '<td class="num">' + row.tokens.issued + '</td>' +
        '<td class="num state-valid">' + row.tokens.valid + '</td>' +
        // EXPIRED IS ITS OWN COLUMN. It was counted in userRows() and shown
        // nowhere, so this table drew "12 issued, 1 valid" and left the other
        // eleven to be read as revoked, forgotten or broken. They are none of
        // those: a token whose lifetime ran out is the ordinary end of a token,
        // and it is the specific thing somebody comes to this page to check
        // after a client started being refused. Same clock as everywhere else —
        // tokenStateOf(), which applies oauth2.clockSkewS.
        '<td class="num state-expired">' + row.tokens.expired + '</td>' +
        '<td class="num state-revoked">' + row.tokens.revoked + '</td>' +
        '<td class="num">' + row.artifacts + '</td>' +
        '<td>' + kit.esc(row.firstAt ? kit.whenText(row.firstAt) : '—') +
        '</td><td>' + kit.esc(kit.whenText(row.lastActivityAt)) + '</td>' +
        '<td><a href="' + kit.esc(href) + '">' +
        t.html('consoleUsers.body.sessionsAndTokens') + '</a></td></tr>';
    }).join('');

    const protocolOptions = [''].concat(json.protocols)
                                .map(function (p) {
      return '<option value="' + kit.esc(p) + '"' +
             (p === wantedProtocol ? ' ' +
          'selected' : '') + '>' +
             kit.esc(p || t.text('consoleUsers.body.anyProtocol')) +
             '</option>';
    }).join('');
    const perOptions = kit.perPageOptions(paging.perPage);

    // THE SECOND-FACTOR COUNTS (2026-09-10), over the WHOLE population rather
    // than the page. A tile that counted one page of twenty would answer a
    // question nobody asked. Since #352 they come from `peopleCensus()`, one
    // pass over the directory, and only the rows drawn below are decorated —
    // `admin-core/CLAUDE.md`, *The users list pages before it decorates*.
    //
    // **AND SINCE #610 THEY COUNT THE DIRECTORY, NOT THE LIST.** The list is
    // capped at `scanLimit` of the directory's people, and on a bulk-loaded
    // realm every tile described the first five thousand of 25,000 —
    // including a "listed below" tile that counted the table's rows, which
    // the capped warning and the paging already say, and which is gone.
    // `directoryCounts` is every person under `ou=users`, counted without
    // listing them (`admin-core/admin_views.ts` defines each member). It is
    // null where the directory offers no tally, and the tiles are then the
    // list's, as they were.
    const dc = json.directoryCounts;
    const tiles = dc
      ? [[dc.people,
          t.text('consoleUsers.body.tileInDirectory')],
         [dc.signedInHere,
          t.text('consoleUsers.body.tileAuthenticated')],
         [dc.neverSignedInHere,
          t.text('consoleUsers.body.tileNeverHere')],
         [json.withActiveSession == null ? '—' : json.withActiveSession,
          t.text('consoleUsers.body.tileActive')],
         [dc.withSecond,
          t.text('consoleUsers.body.tileSecond')],
         [dc.passwordOnly,
          t.text('consoleUsers.body.tilePasswordOnly')],
         [dc.noWayIn,
          t.text('consoleUsers.body.tileNoWayIn')]]
      : [[json.authenticatedHere,
          t.text('consoleUsers.body.tileAuthenticated')],
         [json.known - json.authenticatedHere,
          t.text('consoleUsers.body.tileNeverHere')],
         [json.withActiveSession == null ? '—' : json.withActiveSession,
          t.text('consoleUsers.body.tileActive')],
         [factorCounts.withSecond,
          t.text('consoleUsers.body.tileSecond')],
         [factorCounts.passwordOnly,
          t.text('consoleUsers.body.tilePasswordOnly')],
         [factorCounts.noCredential,
          t.text('consoleUsers.body.tileNoWayIn')]];
    const unreadable = dc ? dc.unreadable : factorCounts.unreadable;
    // HOW OLD THE DIRECTORY'S COUNTS ARE (#684). In a windowed process the
    // directory keeps a count for up to `directoryCountsKeptFor` seconds
    // against another process's writes, so two loads answered by two
    // workers can draw two figures, and during a fast delete a tile could
    // rise on the next load with nothing saying the first figure had an
    // age. Drawn only where that bound exists: a directory in memory has no
    // other process to lag. The age is this browser's clock against the
    // counting process's, floored at nought for a clock that runs behind.
    const countedAt = json.directoryCountedAt
      ? Date.parse(json.directoryCountedAt) : NaN;
    const tilesAge = dc && Number.isFinite(countedAt) &&
                     json.directoryCountsKeptFor !== null &&
                     json.directoryCountsKeptFor !== undefined
      ? kit.note(t.html('consoleUsers.body.tilesAge', {
        at: String(json.directoryCountedAt).slice(11, 19),
        age: String(Math.max(0, Math.round((Date.now() - countedAt) /
                                           1000))),
        max: String(json.directoryCountsKeptFor) }))
      : '';
    // TABS (#2070), the Directory pages' shape (`WebPages.PROTOCOL_TABS`):
    // the tiles and the notes about them are Metadata, the list is a tab
    // headed by the page's own name, and the `Profile photos` settings
    // SETTING_HOMES homes here are the Settings tab.
    const inner = '<div class="tiles">' +
        tiles.filter(function (one) {
          return one[0] !== null && one[0] !== undefined;
        }).map(function (one) {
          return kit.tile(one[0], one[1]);
        }).join('') +
      '</div>' +
      // ---------------------------------------------------------------------
      // WHAT THIS TABLE IS A LIST OF, AND IT CHANGED ON 2026-09-10.
      //
      // It was "every userid this service has been given as part of an
      // interaction that succeeded" — the SEEN registry, and the note said so.
      // It is the UNION of that with this realm's directory people now, because
      // the second-factor roster that used to live on `/admin/mfa` moved onto
      // these columns and that roster's whole value is the people who have
      // NEVER signed in. See peopleRows().
      // ---------------------------------------------------------------------
      kit.note(t.html('consoleUsers.body.everybody')) +
      (dc
        ? kit.note(t.html('consoleUsers.body.tilesCountDirectory',
                          { keeps: json.registryKeeps }))
        : '') +
      tilesAge +
      (json.store
        ? ''
        : kit.warn(t.html('consoleUsers.body.noDirectory'))) +
      (json.capped
        ? kit.warn(t.html('consoleUsers.body.cappedList',
                          { people: json.directoryPeople === null ||
                                    json.directoryPeople === undefined
                              ? '> ' + String(json.scanLimit)
                              : String(json.directoryPeople),
                            limit: String(json.scanLimit) }))
        : '') +
      // The "Show them" link carries an href, so it is code between two
      // pieces of the sentence.
      (unreadable
        ? kit.warn(t.html('consoleUsers.body.unreadable',
                          { count: String(unreadable) }) +
          '<a href="' +
          kit.esc('/admin/users' + kit.queryWith({ factor: 'unreadable' },
            {})) +
          '">' + t.html('consoleUsers.body.showThem') + '</a>.')
        : '') +
      // WHERE AN ISSUED SPIFFE IDENTITY LANDS ON THIS TABLE, said here because
      // the row it produces is easy to misread. It has an artifact and NO
      // authentication, so it falls in the "seen only as a subject" tile above
      // — which is exactly right and is what that tile has always been for.
      // Counting an issuance as a sign-in would be the wrong answer twice over:
      // receiving a credential is not presenting one, and an agent holding
      // FetchX509SVID open re-mints every half-lifetime, so one workload left
      // running overnight would read as several hundred authentications.
      kit.note(t.html('consoleUsers.body.spiffeBefore') +
      '<a href="/admin/ldap/directory">' +
      t.html('consoleUsers.body.theDirectory') + '</a>' +
      t.html('consoleUsers.body.spiffeAnd') +
      '<a href="/admin/cert-issuance#cert-spiffe-overview">' +
      'SPIFFE</a>.') +
      kit.warn(t.html('consoleUsers.body.oneRow')) +

      '<h2 data-tab="people">' + t.html('console.nav.users') + '</h2>' +

      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the list has
      // no heading, so everything below the tiles and their notes — the
      // filter, the door to New user, the table and its totals — is one.
      kit.frame(
      '<form method="get" action="/admin/users"><div class="formrow">' +
        '<label for="q"' + tips.q + '>' +
        t.html('consoleUsers.body.nameContains') + '</label>' +
        '<input type="text" id="q" name="q" size="20"' + tips.q +
        ' value="' + kit.esc(wantedText) +
      '"><label ' +
        'for="protocol"' + tips.protocol + '>' +
        t.html('consoleUsers.body.authenticatedThrough') + '</label>' +
        '<select id="protocol" name="protocol"' + tips.protocol + '>' +
        protocolOptions + '</select>' +
        // THE SECOND-FACTOR FILTER (2026-09-10), which is what `/admin/mfa` was
        // for. `none` is the one an operator actually comes here to run, and it
        // is the reason this page's population had to widen: the people most
        // likely to hold no second factor are the ones who have never signed
        // in.
        '<label for="factor"' + tips.factor + '>' +
        t.html('consoleUsers.body.secondFactor') + '</label>' +
        '<select id="factor" name="factor"' + tips.factor + '>' +
        [['', t.text('consoleUsers.body.factorAnyState')],
         ['any', t.text('consoleUsers.body.factorHoldsOne')],
         ['totp', t.text('consoleUsers.body.factorTotp')],
         ['key', t.text('consoleUsers.body.factorKey')],
         ['none', t.text('consoleUsers.body.factorNone')],
         ['unreadable', t.text('consoleUsers.body.factorUnreadable')]].map(
             function (pair) {
          return '<option value="' + kit.esc(pair[0]) + '"' +
                 (wantedFactor === pair[0] ? ' selected' : '') + '>' +
                 kit.esc(pair[1]) + '</option>';
        }).join('') + '</select>' +
        // #221: a service account is a person, tagged; this narrows to
        // them, or leaves them out.
        '<label for="kind"' + tips.kind + '>' +
        t.html('consoleUsers.body.kind') + '</label>' +
        '<select id="kind" name="kind"' + tips.kind + '>' +
        [['', t.text('consoleUsers.body.kindEverybody')],
         ['service', t.text('consoleUsers.body.kindService')],
         ['person', t.text('consoleUsers.body.kindPerson')]]
          .map(function (pair) {
          return '<option value="' + kit.esc(pair[0]) + '"' +
                 (wantedKind === pair[0] ? ' selected' : '') + '>' +
                 kit.esc(pair[1]) + '</option>';
        }).join('') + '</select>' +
        '<label for="per"' + tips.per + '>' +
        t.html('consoleUsers.body.perPage') + '</label>' +
        '<select id="per" name="per"' + tips.per + '>' +
      perOptions + '</select><button ' +
        'class="secondary"' + tips.filter + '>' +
        t.html('consoleUsers.body.filter') + '</button>' +
        (wantedText || wantedProtocol || wantedFactor || wantedKind
          ? ' <a href="/admin/users">' + t.html('consoleUsers.body.clear') +
            '</a>'
          : '') +
      '</div></form>' +

      // ---------------------------------------------------------------------
      // THE ONE CONTROL ON THIS PAGE, AND SINCE 2026-09-06 IT IS A DOOR RATHER
      // THAN A DEED.
      //
      // It used to be a POST: type a name, press Create, and a person appeared
      // — with a full name, an email address, a date of birth, a street, a
      // locality, a region, a postal code and a nationality, all INVENTED. That
      // was the original design and it had a real justification (an entry has
      // to have values or an issued credential asserts nothing), but it meant
      // the console could create exactly one kind of person: a fictional one,
      // whose every detail then had to be corrected from outside this console.
      //
      // So the button now takes the reader to `/admin/users/new`, where every
      // field a person here has is a box, only the username is required, an
      // empty box records NO VALUE, the invented person is a button rather than
      // the default, and the person can be given a password or an activation
      // link at the moment they are created — none of which fits in a
      // `.formrow` under a table of everybody this service has ever seen.
      //
      // **IT IS A GET FORM AND NOT A POST**, which is what makes it a link with
      // a text box in front of it: nothing is written by pressing it, and the
      // typed name arrives as `?user=` on the page that does the writing. The
      // POST handler on this path is UNCHANGED and still creates — it is what
      // `POST /admin-api/users/create` mirrors (rule 7), and what a test
      // drives.
      // ---------------------------------------------------------------------
      '<form method="get" action="/admin/users/new">' +
        '<div class="formrow">' +
          '<label for="new-username"' + tips.create + '>' +
          t.html('consoleUsers.body.createAUser') +
          '</label>' +
          '<input type="text" id="new-username" name="user" size="20" ' +
                 'placeholder="' +
                 kit.esc(t.text('consoleUsers.body.usernameHint')) + '"' +
                 tips.create + '>' +
          '<button' + kit.tip(t.text('consoleUsers.body.tipGo')) +
          '>' + t.html('consoleUsers.body.createGo') + '</button>' +
        '</div>' +
        kit.note('<strong>' + t.html('consoleUsers.body.takesYou') +
        '<a href="/admin/users/new">' + t.html('consoleUsers.body.newUser') +
        '</a></strong>' + t.html('consoleUsers.body.takesYouRest',
                                 { count: json.personFieldCount })) +
        // THE REALM'S OWN CONTAINER, ASKED FOR RATHER THAN BUILT HERE. This
        // read `ou=users,` + the one base DN setting until 2026-08-25,
        // which is the NAMING CONTEXT and is the default realm's container
        // only: under /realm/acme the page named a DN in a different realm than
        // the one the button writes to, and named it on the very control whose
        // whole subject is where the entry goes. `ldap_server.js` answers the
        // question for the ambient realm, and the fallback is the old string
        // for the build with no directory loaded, where the slot is empty and
        // there is no realm to ask about anyway.
        kit.note(t.html('consoleUsers.body.putsAnEntry',
                        { container: json.newUserContainer })) +
      '</form>' +
      nav.head +
      '<table><tr><th>' + t.html('consoleUsers.body.thUser') + '</th><th>' +
      t.html('consoleUsers.body.thKnownFrom') + '</th><th>' +
      t.html('consoleUsers.body.thAuthenticated') + '</th><th>' +
      t.html('consoleUsers.body.thCanSignIn') + '</th><th>' +
      t.html('consoleUsers.body.thSecondFactor') + '</th><th>' +
      t.html('consoleUsers.body.thProtocols') + '</th><th>' +
      t.html('consoleUsers.body.thRealms') + '</th><th ' +
      'class="num">' + t.html('consoleUsers.body.thSessions') +
      '</th><th class="num">' + t.html('consoleUsers.body.thTokens') +
      '</th><th ' +
      'class="num">' + t.html('consoleUsers.body.thValid') +
      '</th><th class="num">' + t.html('consoleUsers.body.thExpired') +
      '</th><th ' +
      'class="num">' + t.html('consoleUsers.body.thRevoked') +
      '</th><th class="num">' + t.html('consoleUsers.body.thArtifacts') +
      '</th><th>' + t.html('consoleUsers.body.thFirstSeen') + '</th><th>' +
      t.html('consoleUsers.body.thLastActivity') + '</th><th></th></tr>' +
      (rows ||
       '<tr><td colspan="16">' + t.html('consoleUsers.body.nobodyMatches') +
       '</td></tr>') + '</table>' +
      nav.foot +
      // The numbers are parameters rather than a plural's `#`, which would
      // format them (1,000) where this page always drew them bare.
      kit.note(t.html('consoleUsers.body.matched', {
        matched: json.matched, one: json.matched === 1 ? 'yes' : 'no',
        known: json.known })) +
      // WHAT THAT TOTAL IS, AND THE DIRECTORY'S COUNT BESIDE IT (#684).
      // `known` is the length of the list: at most `scanLimit` directory
      // people united with the register, so past the cap it stays put while
      // people outside the slice are deleted, and it disagreed with SCIM's
      // `totalResults` by thousands. Giving `known` the directory's meaning
      // would undo the cap; the footer says which number is which instead.
      (json.directoryPeople === null || json.directoryPeople === undefined
        ? ''
        : kit.note(t.html(json.capped ? 'consoleUsers.body.knownCapped'
                                      : 'consoleUsers.body.knownUncapped', {
          limit: String(json.scanLimit),
          people: String(json.directoryPeople) }))) +
      kit.note(t.html('consoleUsers.body.inMemory',
                      { keeps: json.registryKeeps }))) +

      // Its own `<h2 data-tab="settings">`, the Settings tab.
      (json.settings
        ? SettingsForms.forms(json.settings, '/admin/users', undefined,
                              ctx.t)
        : '');

    return inner;
  }

  // WHAT THIS PERSON CAN ACTUALLY GET IN WITH, which is a different question
  // from the Second factor column beside it and is the one an operator asks
  // first. A second factor is never a way in on its own, so a person with an
  // entry, no password and no passkey the realm lets sign them in on its own
  // cannot sign in at all however much is enrolled on them. (Until #1135 that
  // was "no `primary` key"; a key has no role since, and `primaryKeys` is
  // every key they hold where the realm lets a key be a way in.) That
  // state is the ordinary one for somebody provisioned and not yet activated,
  // and saying "none" plainly is what sends the reader to the activation link
  // — offered when a person is created, and issued for an existing person by
  // `POST /admin-api/users/issue-activation` alone (their row has no button
  // for it).
  /**
   * Draws what a person can sign in with (a password, and passkeys where the
   * realm lets one sign somebody in on its own), or "nothing yet" when they
   * hold neither.
   *
   * @param t - the page's translator
   * @param factors - the person's credential facts, or null when unknown
   * @returns the cell's HTML
   */
  static credentialCell(t, factors) {
    if (!factors) {
      return '<span class="state-none">' +
             t.html('consoleUsers.credentialCell.unknown') + '</span>';
    }
    const parts = [];
    if (factors.password) {
      parts.push(t.text('consoleUsers.credentialCell.password'));
    }
    if (factors.primaryKeys) {
      parts.push(t.text(factors.primaryKeys > 1
        ? 'consoleUsers.credentialCell.passkeys'
        : 'consoleUsers.credentialCell.passkey',
        { count: factors.primaryKeys }));
    }
    if (!parts.length) {
      return '<span class="state-expired" title="' +
        kit.esc(t.text('consoleUsers.credentialCell.nothingTitle')) +
        '">' + t.html('consoleUsers.credentialCell.nothingYet') + '</span>';
    }
    return kit.esc(parts.join(' + '));
  }

  // The Second factor cell, drawn the same way in the list and on the
  // drill-down so that the two cannot say different things about one person. It
  // is a function rather than two pieces of markup for the reason every other
  // shared cell here is one: this one carries the `unreadable` state, and a
  // second copy of that branch would be the copy that forgot it.
  /**
   * Draws a person's second factors (passkeys and authenticator app),
   * marking an enrolment this process cannot read.
   *
   * @param t - the page's translator
   * @param factors - the person's credential facts, or null when unknown
   * @returns the cell's HTML, "none" when no second factor is required
   */
  static secondFactorCell(t, factors) {
    if (!factors) {
      return '<span class="state-none">' +
             t.html('consoleUsers.credentialCell.unknown') + '</span>';
    }
    if (!factors.mfaRequired) {
      return '<span class="state-none">' +
             t.html('consoleUsers.secondFactorCell.none') + '</span>';
    }
    // Each part is markup already (the cell joins them unescaped, as it
    // always did), so the words are drawn with t.html.
    // THE KEYS ARE COUNTED ONCE ON A ROW (#1135): a key has no role, so the
    // keys that answer the second step are the same keys the Sign in with
    // column counts where the realm lets a key be a way in. Counted there,
    // they are only named here; counted nowhere else (a realm where a key
    // is only ever a second factor), they are counted here.
    const parts = [];
    if (factors.mfaKeys) {
      parts.push(factors.primaryKeys
        ? t.html('consoleUsers.secondFactorCell.passkeyNamed')
        : t.html(factors.mfaKeys > 1
          ? 'consoleUsers.secondFactorCell.passkeys'
          : 'consoleUsers.secondFactorCell.passkey',
          { count: factors.mfaKeys }));
    }
    if (factors.totp) {
      parts.push(factors.totpUsable
        ? t.html('consoleUsers.secondFactorCell.totp')
        : '<span class="state-expired" title="' +
          kit.esc(t.text('consoleUsers.secondFactorCell.unreadableTitle', {
            why: (factors.totpDetail && factors.totpDetail.why) ||
                 t.text('consoleUsers.secondFactorCell.unusable') })) +
          '">' + t.html('consoleUsers.secondFactorCell.unreadable') +
          '</span>');
    }
    return parts.join(' + ');
  }

  // WHERE THIS ROW CAME FROM. Two sources and three answers, and the third —
  // both — is the ordinary one: nearly every door that creates a directory
  // entry also calls `stats.noteKnownIdentity()`. The interesting rows are the
  // ones that are only one, and they mean different things: DIRECTORY alone is
  // somebody the registry has forgotten or never held (it is capped at
  // `stats.MAX_USERS` and the directory is not), and SEEN alone is an identity
  // with no entry — a client, an LDAP bind DN, or a subject something was
  // issued for without anybody being present.
  /**
   * Draws where a users-list row came from: both, the directory alone, or
   * seen by this service alone.
   *
   * @param t - the page's translator
   * @param row - a row of the users list
   * @param registryKeeps - how many identities the registry keeps
   *   (`stats.MAX_USERS`)
   * @returns the cell's HTML
   */
  static sourceCell(t, row, registryKeeps) {
    const seen = !!(row.authenticated || row.knownBy !== 'directory');
    if (seen && row.inDirectory) {
      return '<span class="state-valid" title="' +
        kit.esc(t.text('consoleUsers.sourceCell.bothTitle')) +
                 '">' + t.html('consoleUsers.sourceCell.both') + '</span>';
    }
    if (row.inDirectory) {
      return '<span title="' +
        kit.esc(t.text('consoleUsers.sourceCell.directoryTitle',
                       { keeps: registryKeeps })) +
                 '">' + t.html('consoleUsers.sourceCell.directory') +
                 '</span>';
    }
    return '<span title="' +
      kit.esc(t.text('consoleUsers.sourceCell.seenTitle')) +
      '">' + t.html('consoleUsers.sourceCell.seen') + '</span>';
  }

  /**
   * Draws the page's body from its view.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer of the page's management API operation
   * @returns the body as HTML
   */
  static newUserBody(ctx, json) {
    // The page's words are its translator's (#539 phase 6); the fields,
    // their groups and the ways in are the view's and drawn as they come.
    const t = kitEscaping(ctx.t);
    const given = json.prefill || {};
    const values = given.fields || {};
    const username = json.username;
    const credential = json.credential;
    const realm = json.realm;
    const container = json.container;
    const development = !!json.offersExampleData;
    const view = String(given.view || '') === 'advanced' ? 'advanced'
      : 'simple';
    // THE BOXES' VALUES: a redraw ("+", the bin, the view switch) keeps every
    // box as it was, an empty one included; otherwise what was posted, or
    // what Fill invented.
    const gridValues = given.draft
      ? kit.gridValuesFromDraft(given.draft, json.longTextAttributes)
      : {};
    if (!given.draft) {
      Object.keys(values).forEach(function (name) {
        gridValues[name] = [].concat(values[name] === undefined ||
                                     values[name] === null
          ? [] : values[name]).map(String);
      });
    }

    // NO DIRECTORY IN THIS PROCESS. The form is left OUT rather than drawn and
    // refused, which is `newApplicationPage()`'s shape and is right for the
    // same reason: `createUser()` would answer with exactly this sentence, and
    // a form whose only possible outcome is that message is a control that lies
    // about what it does.
    let inner;
    if (!json.directory) {
      // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the page is
      // this one warning, so the warning is its frame.
      inner = kit.frame(
        kit.warn(t.html('consoleUsers.newUserBody.noDirBefore') +
        '<a href="/admin/users">' + t.html('consoleUsers.newUserBody.users') +
        '</a>' + t.html('consoleUsers.newUserBody.noDirAfter')));
    } else {

      inner = '<div class="tiles">' +
          kit.tile(UsersPage.newUserFieldRows(json, 'advanced').length,
                    t.text('consoleUsers.newUserBody.tileFields')) +
          // WHAT THE ATTRIBUTE POLICY REQUIRES (#1066): uid (the username),
          // cn and sn always, and the realm's own; it was a constant 1.
          kit.tile((json.requiredAttributes || []).length || 1,
                   t.text('consoleUsers.newUserBody.tileRequiredPolicy')) +
          kit.tile(json.credentials.length,
                   t.text('consoleUsers.newUserBody.tileWaysIn')) +
          kit.tile(development ? t.text('consoleUsers.newUserBody.yes')
                               : t.text('consoleUsers.newUserBody.no'),
                   t.text('consoleUsers.newUserBody.tileExample')) +
        '</div>' +

        kit.note(t.html('consoleUsers.newUserBody.lands',
                        { container: container,
                          realm: realm ? realm.name : 'Default' })) +

        kit.note(t.html('consoleUsers.newUserBody.notSecondStore')) +

        // Two links in the warning, so it is three messages around them.
        kit.warn(t.html('consoleUsers.newUserBody.emptyBefore') +
        '<a href="/admin/users">' + t.html('consoleUsers.newUserBody.users') +
        '</a>' + t.html('consoleUsers.newUserBody.emptyMiddle') +
        '<a href="/admin/vc">' +
        t.html('consoleUsers.newUserBody.credentialClaims') + '</a>' +
        t.html('consoleUsers.newUserBody.emptyAfter')) +

        '<form method="post" action="/admin/users/new" class="newapp"><input ' +
        'type="hidden" name="action" value="create">' +
        // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): each `<h2>`
        // of the form is a frame inside it, the buttons in the last.
        // THE USERNAME IS CALLED OUT AS EVERY REQUIRED FIELD IS (#1132): the
        // directory create forms' cell (`kit.createFields()`), a red rule,
        // an asterisk and "required", where it was a bare box whose being
        // required was said only in the note under it.
        kit.frame('<h2>' +
        t.html('consoleUsers.newUserBody.whoHeading') + '</h2>' +
        // FROM THE ANSWER'S `createFields` (#1132's follow-ups), as every
        // create page draws its required fields, rather than a row of its
        // own that could disagree with the create.
        kit.createFields(kit.createRows(UsersPage.createFieldsNamed(json,
          ['username']), {
          username: { label: t.html('consoleUsers.newUserBody.username'),
                      placeholder: t.text(
                        'consoleUsers.newUserBody.usernameHint'),
                      attrs: { maxlength: 256 } } }),
          { username: username }, t) +
        // NOT THE ONLY REQUIRED FIELD (#1066): the attribute policy requires
        // cn and sn as well, and the realm may add more, each outlined in
        // the grid below.
        kit.note(t.html('consoleUsers.newUserBody.usernameRequired'))) +

        kit.frame('<h2>' + t.html('consoleUsers.newUserBody.howHeading') +
        '</h2>' +
        '<table><tr><th>' + t.html('consoleUsers.newUserBody.thChoose') +
        '</th><th>' + t.html('consoleUsers.newUserBody.thOption') +
        '</th><th>' + t.html('consoleUsers.newUserBody.thMeans') +
        '</th></tr>' +
        json.credentials.map(function (choice) {
          return UsersPage.credentialChoiceRow(choice, credential);
        }).join('') +
        '</table><div class="formrow"><label ' +
        'for="new-password">' + t.html('consoleUsers.newUserBody.password') +
        '</label><input type="password" ' +
        'id="new-password" name="password" size="28" maxlength="1024" ' +
        'autocomplete="new-password"><label ' +
        'for="new-password-confirm">' +
        t.html('consoleUsers.newUserBody.again') + '</label><input ' +
        'type="password" ' +
        'id="new-password-confirm" name="passwordConfirm" size="28" ' +
        'maxlength="1024" autocomplete="new-password"></div>' +
        // The policy link sits inside the <strong>, so the sentence is
        // messages around both.
        kit.note(t.html('consoleUsers.newUserBody.passwordReadOnly') +
        '<strong>' + t.html('consoleUsers.newUserBody.mustMeet') +
        '<a href="/admin/policies">' +
        t.html('consoleUsers.newUserBody.passwordPolicy') + '</a>' +
        (json.passwordPolicy && json.passwordPolicy.enforced
          ? '</strong>' + t.html('consoleUsers.newUserBody.enforcedHere',
              { rules: json.passwordPolicy.rules.join('; ') })
          : t.html('consoleUsers.newUserBody.inProductMode') + '</strong>' +
            t.html('consoleUsers.newUserBody.notChecked')) +
        t.html('consoleUsers.newUserBody.passwordRefused')) +
        kit.mailLinkBox(t.text('consoleUsers.newUserBody.activationLink'),
                        json.mailAvailable, t)) +

        // A SERVICE ACCOUNT FROM THE START (#221): the box, its owner and its
        // push destination, checked before the person is created — so a
        // refused owner creates nobody.
        kit.frame('<h2>' + t.html('consoleUsers.newUserBody.saHeading') +
        '</h2>' +
        '<div class="formrow"><label><input type="checkbox" ' +
        'name="serviceAccount" value="true"' +
        (given.serviceAccount === 'true' || given.serviceAccount === true
          ? ' checked' : '') + '> ' +
        t.html('consoleUsers.newUserBody.saLabel') + '</label></div>' +
        // THE OWNERS (#600), one per line — a create has no person page yet
        // to search from; the person's Service account tab is where owners
        // are found and added afterwards — and the push destination with
        // the secret's name there. CELLS OF THE ANSWER'S `createFields`
        // (#1132's follow-ups): the owners are required while the box is
        // ticked (and the realm's policy requires one), and the destination
        // and the secret's name each once the other holds anything, marked
        // as the create refuses (STS-SVCACCT-0023, 0026), the mark moving
        // with the box and the text (`wireConditionalRequirements()`).
        kit.createFields(kit.createRows(UsersPage.createFieldsNamed(json,
          ['owners', 'destination', 'secretName']), {
          owners: { label: t.html('consoleUsers.newUserBody.owner'),
                    type: 'long',
                    placeholder: kit.unescapeText(
                      t.html('consoleUsers.newUserBody.ownerHint')) },
          destination: { label: t.html('consoleUsers.newUserBody.destination'),
                         attrs: { size: 40 } },
          secretName: { label: t.html('consoleUsers.newUserBody.secretName'),
                        attrs: { size: 28 } } }),
          { serviceAccount: given.serviceAccount === true ||
                            given.serviceAccount === 'true' ? 'true' : '',
            owners: [].concat(given.owners == null ? [] : given.owners)
              .join('\n'),
            destination: given.destination || '',
            secretName: given.secretName || '' }, t) +
        kit.note(t.html('consoleUsers.newUserBody.saBefore') + '<a ' +
        'href="/admin/policies#serviceAccount">' +
        t.html('consoleUsers.newUserBody.saPolicy') + '</a>' +
        t.html('consoleUsers.newUserBody.saAfter')) +
        // AND IT IS FOR GOOD (rcbj, 2026-11-15): the Service account tab's
        // own sentence, in the amber box, beside the box that makes one.
        '<div class="warn">' +
        t.html('consoleUsers.serviceAccountSection.permanentNote') +
        '</div>') +

        // THE FIELD GRID (rcbj, 2026-10-01): the same typed fields, under the
        // same group headings, as a person's Attributes tab, drawn from
        // `ldap/person_editor.ts` and the credential catalogue — so this form
        // and the tab cannot offer different attributes, and a create holds
        // every value to the rules an edit does. The simplified view is the
        // names and contact details somebody creating a person usually has; the
        // advanced view is every field. The switch, "+" and the bin are submit
        // buttons that redraw this form with everything typed kept.
        kit.frame('<h2>' + (view === 'advanced'
          ? t.html('consoleUsers.newUserBody.everythingHeading')
          : t.html('consoleUsers.newUserBody.whatHeading')) + '</h2>' +
        kit.note(t.html('consoleUsers.newUserBody.gridBefore') +
        '<a href="/admin/vc">' +
        t.html('consoleUsers.newUserBody.credentialClaims') + '</a>' +
        t.html('consoleUsers.newUserBody.gridAfter')) +
        (development
          ? kit.note(t.html('consoleUsers.newUserBody.uidNote'))
          : '') +
        // WHAT A CREATE MUST CARRY (#396): the realm's attribute policy,
        // each field it names marked "required" in the grid below. The list
        // is the view's; the link is markup a message cannot carry.
        (json.requiredAttributes && json.requiredAttributes.length
          ? kit.note(t.html(json.requiredEnforced
              ? 'consoleUsers.newUserBody.requiredEnforced'
              : 'consoleUsers.newUserBody.requiredNotEnforced',
              { list: json.requiredAttributes.join(', ') }) +
              '<a href="/admin/policies#attributes">' +
              t.html('consoleUsers.newUserBody.requiredPolicy') + '</a>.')
          : '') +
        '<input type="hidden" name="view" value="' + kit.esc(view) + '">' +
        '<div class="formrow fg-view"><span class="sub">' +
        (view === 'advanced'
          ? t.html('consoleUsers.newUserBody.advancedView')
          : t.html('consoleUsers.newUserBody.simpleView')) +
        '</span><button type="submit" class="secondary" name="switchview" ' +
        'value="' + (view === 'advanced' ? 'simple' : 'advanced') +
        '" formaction="/admin/users/new" formnovalidate' +
        kit.tip(t.text('consoleUsers.newUserBody.switchTip')) + '>' +
        (view === 'advanced'
          ? t.html('consoleUsers.newUserBody.showSimple')
          : t.html('consoleUsers.newUserBody.showAdvanced')) +
        '</button></div>' +
        UsersPage.newUserFieldGrid(t, json, view, gridValues,
          given.draft || null) +

        // TWO SUBMITS, AND ONLY ONE OF THEM CARRIES A NAME. `action=create` is
        // a
        // HIDDEN FIELD, the way every other form on this console spells its
        // action, and Create is an ordinary unnamed button; Fill carries
        // `fill=yes` of its own and the handler reads that FIRST, so a press of
        // it cannot be mistaken for a create even though `action` still says
        // create.
        //
        // **THE ALTERNATIVE — TWO BUTTONS BOTH NAMED `action` — LOOKS TIDIER
        // AND
        // BREAKS TWO THINGS.** A form with two controls of one name has a
        // `RadioNodeList` at `form.elements.action` rather than an element, and
        // `.value` on one of those is empty unless they are radios: so anything
        // that finds a form by the action it posts — which is how this
        // console's
        // own browser suite finds every form it presses — stops finding this
        // one.
        // And a browser that submitted BOTH values (a hidden field plus a named
        // button) would post `action` twice, which is precisely the ambiguity
        // `common/validation.js` refuses everywhere else rather than resolving.
        '<div class="formrow">' +
          '<button type="submit">' +
          t.html('consoleUsers.newUserBody.createUser') + '</button>' +
          (development
            ? ' <button type="submit" name="fill" value="yes" ' +
              'class="secondary">' +
              t.html('consoleUsers.newUserBody.fill') + '</button>'
            : '') +
        '</div>' +

        (development
          ? kit.note(t.html('consoleUsers.newUserBody.fillNote'))
          : kit.warn(t.html('consoleUsers.newUserBody.productBefore') +
            '<a href="/admin/config">' +
            t.html('consoleUsers.newUserBody.configuration') + '</a>' +
            t.html('consoleUsers.newUserBody.productAfter')))) +

        // THE INVENTION SWITCH, AND IT IS A HIDDEN FIELD RATHER THAN A CHOICE.
        // This page's whole promise is that nothing is made up unless the
        // button
        // that makes it up was pressed, so `invent=no` is what it always sends;
        // the invented person is reachable from here through Fill, where it is
        // visible and editable, and through the API for a caller that wants the
        // old behaviour.
        '<input type="hidden" name="invent" value="no">' +
        '</form>' +

        kit.note(t.html('consoleUsers.newUserBody.persistBefore') +
        '<a href="/admin/persistence">' +
        t.html('consoleUsers.newUserBody.persistence') + '</a>' +
        t.html('consoleUsers.newUserBody.persistAfter') +
        (json.persistence.persistsDirectory
          ? t.html('consoleUsers.newUserBody.persistYes',
                   { mode: json.persistence.mode })
          : t.html('consoleUsers.newUserBody.persistNo'))) +

        kit.warn(t.html('consoleUsers.newUserBody.notOnUsersBefore') + '<a ' +
        'href="/admin/ldap/directory">' +
        t.html('consoleUsers.newUserBody.theDirectory') + '</a>' +
        t.html('consoleUsers.newUserBody.notOnUsersAfter')) +

        kit.note(t.html('consoleUsers.newUserBody.populateBefore') + '<a ' +
          'href="/admin/vc">' +
        t.html('consoleUsers.newUserBody.credentialClaims') + '</a>' +
        t.html('consoleUsers.newUserBody.populateAfter')) +

        kit.note('<a href="/admin/users">' +
        t.html('consoleUsers.newUserBody.users') + '</a> &middot; <a ' +
        'href="/admin/ldap/directory">' +
        t.html('consoleUsers.newUserBody.everyEntry') + '</a> ' +
        '&middot; <a href="/admin/vc">' +
        t.html('consoleUsers.newUserBody.credentialClaims') +
        '</a> &middot; <a ' +
        'href="/admin-api/docs#operation/createUser">' +
        t.html('consoleUsers.newUserBody.sameAct') + '</a>.');

    }

    return inner;
  }

  /**
   * Draws one way in a new person can be given as a radio-button row.
   *
   * @param choice - the credential choice (id, label, what)
   * @param chosen - the id of the choice already selected
   * @returns the row as HTML
   */
  static credentialChoiceRow(choice, chosen) {
    const id = 'cred-' + choice.id;
    return '<tr><td><input type="radio" id="' + kit.esc(id) +
           '" name="credential" ' +
                                                          'value="' +
      kit.esc(choice.id) + '"' + (chosen === choice.id ? ' checked' : '') +
      '></td><td><label for="' + kit.esc(id) + '"><strong>' +
      kit.esc(choice.label) +
                                                          '</strong></label>' +
                                                          '</td><td ' +
      'class="why">' + kit.note(choice.what) + '</td></tr>';
  }

  /**
   * Draws `/admin/users/new`'s field grid: the view's fields under the
   * person field groups' headings.
   *
   * @param t - the page's translator
   * @param json - the form's answer (`fieldRows`, `fieldGroups`)
   * @param view - `simple` or `advanced`
   * @param values - the boxes' values by attribute
   * @param draft - the posted form of a redraw, or null on a first draw. A
   *   list the form did not draw before (a first draw, or a field the view
   *   switch has just added) gets one empty box, which a create reads as no
   *   value; a list the form did draw keeps its boxes as posted
   * @returns the grid as HTML
   */
  static newUserFieldGrid(t, json, view, values, draft) {
    const rows = UsersPage.newUserFieldRows(json, view);
    // ONE BOX FOR A LIST ON THE FIRST DRAW: cn, sn and the telephone numbers
    // are multi-valued in their RFCs, and a form showing only "+" for the
    // names a person is created with reads as a form with no name boxes.
    const drawn = {};
    Object.keys(draft || {}).forEach(function (key) {
      if (key.indexOf('field.') === 0) {
        drawn[key.slice('field.'.length).replace(/\.\d+$/, '')] = true;
      }
    });
    if (draft && draft.grow) {
      drawn[String(draft.grow)] = true;
    }
    if (draft && draft.drop) {
      drawn[String(draft.drop).replace(/\.\d+$/, '')] = true;
    }
    rows.forEach(function (row) {
      if (row.type === 'array' && !drawn[row.attribute] &&
          !(values[row.attribute] || []).length) {
        values[row.attribute] = [''];
      }
    });
    const html = json.fieldGroups.map(function (group) {
      const mine = rows.filter(function (row) {
        return row.group === group.id;
      });
      if (!mine.length) {
        return '';
      }
      return '<div class="fg-group"><h3' + kit.tip(group.what) + '>' +
        kit.esc(group.label) + '</h3><div class="fg">' +
        mine.map(function (row) {
          return kit.fieldGridCell(row, values,
                                    { redraw: '/admin/users/new' }, t);
        }).join('') + '</div></div>';
    }).join('');
    return html;
  }

  /**
   * The answer's `createFields` rows for some of New user's fields, in the
   * order asked (#1132): a field the answer does not carry is drawn as an
   * optional one, so an older answer still draws its form.
   *
   * @param json - the `/admin-api/users/new` answer
   * @param names - the fields wanted
   * @returns `[{ name, required, requiredWhen }]`
   */
  static createFieldsNamed(json, names) {
    const served = (json && json.createFields) || [];
    return names.map(function (name) {
      const found = served.filter(function (one) {
        return one && one.name === name;
      })[0];
      return found || { name: name, required: false };
    });
  }

  /**
   * The fields `/admin/users/new` draws, as field grid rows: every attribute
   * a person's Attributes tab edits, and the credential catalogue's others
   * (the address), each with its group, example and tooltip.
   *
   * @param json - the form's answer, whose `fieldRows` are every field
   * @param view - `simple` or `advanced`
   * @returns the rows, in group order
   */
  static newUserFieldRows(json, view) {
    // Every field the form can draw is the answer's (`fieldRows`, built by
    // `admin_views.newUserFieldRows()` since #446); a view is a filter.
    const shown = json.fieldRows.filter(function (row) {
      return view === 'advanced' || row.simple;
    });
    return shown;
  }

  /**
   * Draws the page's body from its view.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer of the page's management API operation
   * @returns the body as HTML
   */
  static detail(ctx, json) {
    // The page's words are its translator's (#539 phase 6), and every
    // section below is handed it; what the view carries is drawn as it
    // comes.
    const t = kitEscaping(ctx.t);
    const row = json.user;
    const page = json.page;
    const key = page.key;
    const params = page.params;
    const back = page.back;
    const counts = page.counts;
    const gate = { write: ctx.write };
    // THE TWO SECTIONS ARE MARKUP, AND THE LAYER HANDS BACK ONLY THEIR JSON.
    // The first pass of the 2026-09-12 split read `view.directory` and
    // `view.mfa` here and concatenated their `.html` — which the layer never
    // builds — so the directory entry and the second factors vanished from
    // this page while `/admin-api/users?user=` went on answering both. Since
    // #446 both are drawn from that answer, so the page and the resource keep
    // one source for what those panels say.
    const directory = UsersPage.ldapObjectSection(t, row, json.ldap,
                                                  json.subject);
    const mfaParts = UsersPage.mfaSection(t, row, key, gate, back, page.mfa);
    const mfa = mfaParts.factors;
    const sessionsNav = kit.pageNavPair('/admin/users', params,
                                         json.sessionsPaging, t);
    // A session's tokens arrive with it, paged, and the block draws that page.
    const sessionBlocks = json.sessions.map(function (session) {
      return kit.frame(UsersPage.sessionBlock(t, session,
        { shown: session.tokens, paging: session.tokensPaging },
        back, params));
    }).join('');

    // ONE NAME PER LIST, and it is the name the reply's array carries: the
    // parameter is `<array>Page` and the paging object beside it is
    // `<array>Paging`. Shortening these two to `endedPage` and
    // `sessionlessPage` read better and was wrong — a caller reading
    // `tokensWithNoSession` in the reply had to be told separately that the
    // parameter moving it was called something else, which is the sort of thing
    // a document gets right and a client author never finds.
    const endedNav = kit.pageNavPair('/admin/users', params,
                                      json.tokensOnEndedSessionsPaging, t);
    const sessionlessNav = kit.pageNavPair('/admin/users', params,
                                            json.tokensWithNoSessionPaging, t);
    const artifactNav = kit.pageNavPair('/admin/users', params,
                                         json.artifactsPaging, t);

    const inner = (page.riskAsked ? UsersPage.riskBadge(t, json.risk) : '') +
      '<div class="tiles">' +
        kit.tile(row.authentications,
                 t.text('consoleUsers.detail.tileAuthentications')) +
        kit.tile(row.protocols.length,
                 t.text('consoleUsers.detail.tileProtocols')) +
        kit.tile(counts.live, t.text('consoleUsers.detail.tileSessions')) +
        kit.tile(counts.tokens, t.text('consoleUsers.detail.tileTokens')) +
        kit.tile(counts.valid, t.text('consoleUsers.detail.tileValid')) +
        kit.tile(counts.expired, t.text('consoleUsers.detail.tileExpired')) +
        kit.tile(counts.artifacts,
                  t.text('consoleUsers.detail.tileArtifacts')) +
      '</div>' +
      // A PERSON'S PAGE AS TABS (rcbj, 2026-10-01), the application page's
      // model: one tab per part of the page, the Attributes tab a typed field
      // grid one sub-tab per group, and Credentials one sub-tab per kind of
      // credential. `kit.tabbedPanels()` argues the mechanism: a control's
      // answer lands at a fragment inside its own tab, so the tab is shown
      // again.
      kit.tabbedPanels('usertabs', [
        { id: 'utab-overview', label: t.text('consoleUsers.detail.tabOverview'),
          html:
      kit.note(t.html('consoleUsers.detail.overviewBefore',
                      { name: row.name }) +
      '<a href="/admin/users">' + t.html('consoleUsers.detail.oneRow') +
      '</a>' +
      (row.authenticated
        ? t.html('consoleUsers.detail.presented',
                 { count: row.authentications })
        : t.html('consoleUsers.detail.neverAuthenticated')) +
      (row.isClient
        ? t.html('consoleUsers.detail.isClient')
        : '')) +

      // THE SAME PERSON AS A PICTURE. This page is the LEDGER — every token
      // with its state and its revoke button, grouped by the session it was
      // issued on — and the diagram is the RELATIONSHIPS: who holds what, by
      // which grant, and who delegated in their name. Neither is the other's
      // summary, so the link says which question the other page answers rather
      // than offering itself as "more detail".
      kit.note('<a class="btn" href="' +
        kit.esc('/admin/delegation/user' + kit.queryWith({ user: key }, {})) +
        '">' + t.html('consoleUsers.detail.seePicture') + '</a> ' +
      t.html('consoleUsers.detail.pictureNote')) +

      // EVERY SECTION OF EVERY TAB IS A FRAME (`secframe`, rcbj
      // 2026-11-16), as Key pairs' are: its heading inside, and each block
      // under it a frame inside that.
      kit.frame('<h2>' + t.html('consoleUsers.detail.namesHeading') + '</h2>' +
      kit.note(t.html('consoleUsers.detail.namesNote')) +
      '<table><tr><th>' + t.html('consoleUsers.detail.thPresented') +
      '</th><th class="num">' + t.html('consoleUsers.detail.thTimes') +
      '</th></tr>' +
      (row.forms.map(function (form) {
        return '<tr><td><code>' + kit.esc(form.form) +
               '</code></td><td class="num">' + form.count + '</td></tr>';
      }).join('') || '<tr><td colspan="2">—</td></tr>') + '</table>' +
      (row.realms.length
        ? kit.note(t.html('consoleUsers.detail.kerberosRealms') +
          kit.codeList(row.realms.map(function (r) { return r.realm; })) + '.')
        : '')) +

      kit.frame('<h2>' + t.html('consoleUsers.detail.howHeading') +
      '</h2><table><tr>' +
      '<th>' + t.html('consoleUsers.detail.thProtocol') + '</th><th ' +
      'class="num">' + t.html('consoleUsers.detail.thTimes') + '</th><th>' +
      t.html('consoleUsers.detail.thMethods') + '</th><th>' +
      t.html('consoleUsers.detail.thLast') + '</th></tr>' +
      (row.protocols.map(function (family) {
        return '<tr><td>' + kit.esc(family.protocol) + '</td>' +
          '<td class="num">' + family.count + '</td>' +
          '<td>' + kit.esc(family.methods.map(function (m) {
            return m.method + ' ×' + m.count;
          }).join('; ')) + '</td>' +
          '<td>' + kit.esc(kit.whenText(family.lastAt)) + '</td></tr>';
      }).join('') || '<tr><td colspan="4">' +
        t.html('consoleUsers.detail.neverHere') + '</td></tr>') +
        '</table>' +
      UsersPage.authenticationTable(t, row, page.maxEventsPerUser, params,
                                    json)) },
        { id: 'utab-authentications',
          label: t.text('consoleUsers.detail.tabAuthentications'),
          html: kit.frame(UsersPage.authenticationsSection(t, params,
                                                           json)) },
        { id: 'utab-activity', label: t.text('consoleUsers.detail.tabActivity'),
          html:
      kit.perPageForm('/admin/users#utab-activity', 'user', key,
                       json.artifactsPaging.perPage,
                       t.html('consoleUsers.detail.blocksNote',
                              { blocks: page.blocksPerPage,
                                per: page.perPage }),
                       kit.filterOnly(kit.listViewOf('/admin/users',
                                                       ctx.query)), t) +

      kit.frame('<h2>' + t.html('consoleUsers.detail.sessionsHeading') +
      '</h2>' +
      kit.note(t.html('consoleUsers.detail.sessionsNote')) +
      sessionsNav.head +
      (sessionBlocks || kit.note(t.html('consoleUsers.detail.noSession'))) +
      sessionsNav.foot +
      UsersPage.withoutActivityLine(t, json.authenticationsWithoutActivity) +

      (counts.ended
        ? kit.frame('<h3>' + t.html('consoleUsers.detail.endedHeading') +
          '</h3>' +
          kit.note(t.html('consoleUsers.detail.endedNote')) +
          endedNav.head +
          UsersPage.userTokenTable(t, json.tokensOnEndedSessions, back, '') +
          endedNav.foot)
        : '') +

      (counts.sessionless
        ? kit.frame('<h3>' + t.html('consoleUsers.detail.sessionlessHeading') +
          '</h3>' +
          kit.note(t.html('consoleUsers.detail.sessionlessNote')) +
          sessionlessNav.head +
          UsersPage.userTokenTable(t, json.tokensWithNoSession, back, '') +
          sessionlessNav.foot)
        : '')) +

      kit.frame('<h2>' + t.html('consoleUsers.detail.artifactsHeading') +
      '</h2>' +
      kit.note(t.html('consoleUsers.detail.artifactsNote')) +
      artifactNav.head + UsersPage.userArtifactTable(t, json.artifacts) +
      artifactNav.foot) },
        { id: 'utab-attributes',
          label: t.text('consoleUsers.detail.tabAttributes'), html:
          UsersPage.personFieldsSection(t, key, json.attributeEditor, gate,
                                   back, json.state, page.fieldGroups,
                                   UsersPage.claimsDocument(json)) },
        { id: 'utab-credentials',
          label: t.text('consoleUsers.detail.tabCredentials'), html:
          kit.subTabbedPanels(t.text('consoleUsers.detail.tabCredentials'), [
            // What they sign IN with, as a second factor or alone.
            { id: 'ucred-factors',
              label: t.text('consoleUsers.detail.tabFactors'), html: mfa },
            // What an administrator can do to their password and second
            // factors (2026-09-13); a reset signs the person out as well.
            { id: 'ucred-password',
              label: t.text('consoleUsers.detail.tabPassword'),
              html: UsersPage.userCredentialControlsSection(t, key,
                                                       json.factors,
                                                       gate, back,
                                                       page.delegation,
                                                       json.subject) },
            // Whether they are a SERVICE ACCOUNT (#221), and its rotation.
            { id: 'ucred-service',
              label: t.text('consoleUsers.detail.tabService'),
              html: UsersPage.serviceAccountSection(t, key,
                                                    json.serviceAccount,
                                                    gate, back,
                                                    page.serviceAccountRules,
                                                    json.state) },
            // What they can SIGN a grant with (2026-09-13).
            { id: 'ucred-keys', label: t.text('consoleUsers.detail.tabKeys'),
              html: UsersPage.userCredentialsSection(t, key, page.keyPairs,
                                                gate, back) +
                    mfaParts.keyCertificates },
            // Self-issued subjects and the DIDs this realm publishes.
            { id: 'ucred-self-issued',
              label: t.text('consoleUsers.detail.tabSelfIssued'),
              html: mfaParts.selfIssued },
            // Their Kerberos account, and a keytab for it (#59).
            { id: 'ucred-kerberos', label: 'Kerberos',
              html: UsersPage.userKerberosSection(t, key, json.kerberos,
                                                  gate) }
          ].concat(UsersPage.tokenSubTabs(ctx, t, key, json, mfaParts))) },
        // Which partners' subjects sign them in (#109): a link is another way
        // in, so it has a tab of its own beside Credentials.
        { id: 'utab-federation',
          label: t.text('consoleUsers.detail.tabFederation'),
          html: kit.frame(UsersPage.userFederationLinksSection(t, key,
            { shown: json.federationLinks, paging: json.federationLinksPaging },
            gate, back, params, page.serviceProviders)) },
        // The GNAP grants they are the resource owner of (#432 phase 7): a
        // grant is access they gave an application, so it has a tab of its
        // own beside the links, with a Revoke per grant.
        { id: 'utab-gnap', label: t.text('consoleUsers.detail.tabGnap'),
          html: kit.frame(UsersPage.userGnapGrantsSection(t, key,
            { rows: json.gnapGrants, paging: json.gnapGrantsPaging,
              cells: json.gnapGrantsCells }, gate, params)) },
        // Their UMA 2.0 (#1195): the GNAP tab's arrangement for the other
        // grant this realm makes over a person's resources. Read here; an
        // RPT is revoked and an application's document edited on /admin/uma,
        // and a person's own document is theirs, on /portal/shared.
        { id: 'utab-uma', label: t.text('consoleUsers.detail.tabUma'),
          html: kit.frame(UsersPage.userUmaSection(t, key, json.uma)) },
        // Every attribute the entry holds, and the one-attribute forms the
        // Attributes tab replaced as the usual door (#228).
        { id: 'utab-entry', label: t.text('consoleUsers.detail.tabEntry'),
          html: kit.frame(directory) +
            kit.frame(UsersPage.userAttributesSection(t, key,
                                                      json.attributeEditor,
                                                      gate, back)) },
        // The person as an LDIF file, out and back in: the application
        // page's Import / export tab (#546) on a person's page (2026-11-14).
        { id: 'utab-import-export',
          label: t.text('consoleUsers.ldif.tab'),
          html: UsersPage.userLdifSection(t, key, gate, back) },
        { id: 'utab-signout', label: t.text('consoleUsers.detail.tabSignOut'),
          html:
      // ---------------------------------------------------------------------
      // TWO BUTTONS, AND THE ORDER IS THE ARGUMENT (2026-09-05).
      //
      // There was ONE here and it was labelled "Revoke everything for <name>",
      // which is what somebody reaching for a global sign-out would press. It
      // revoked JWTs and nothing else — so the person stayed SIGNED IN, and the
      // next `/oauth2/authorize`, `/wsfed`, `/saml2/sso` or `/saml11/sso`
      // request minted a fresh set of tokens on the spot. From the outside that
      // is close to a no-op, and the label said the opposite.
      //
      // The narrow act is worth keeping — "take these credentials out of
      // circulation and leave the session alone" is a real thing to want, and
      // it is what `/oauth2/revoke` does — so it stayed, renamed to say what it
      // does. What was ADDED is the act the old label promised, and it is the
      // SAME one `/admin/logout` performs: `logoutReader.terminate()` with an
      // empty selection, which walks every family (eleven since #38) in
      // `endOrder` so the
      // front-channel notifications are built before the session they hang off
      // is destroyed. A second implementation here would be a second answer to
      // "what is a live session", which is the thing rule 3m exists to prevent.
      //
      // The global one is FIRST because it is the one the old label described.
      // ---------------------------------------------------------------------
      kit.frame('<h2>' + t.html('consoleUsers.detail.signOutHeading') +
      '</h2>' +
      kit.note(t.html('consoleUsers.detail.signOutBefore') + '<a ' +
      'href="' + kit.esc('/admin/logout' + kit.queryWith({}, { user:
        UsersPage.exactName(key, json.subject) })) +
      '">' + t.html('consoleUsers.detail.signOutPage') + '</a>' +
      t.html('consoleUsers.detail.signOutAfter')) +
      kit.note(t.html('consoleUsers.detail.cannotDo')) +
      '<form method="post" action="/admin/logout">' +
        '<input type="hidden" name="action" value="global">' +
        '<input type="hidden" name="user" value="' +
        kit.esc(UsersPage.exactName(key, json.subject)) + '">' +
        '<input type="hidden" name="from" value="users">' +
        '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
        '<div class="formrow"><button class="danger"' +
        kit.tip(t.text('consoleUsers.detail.signOutTip')) + '>' +
        t.html('consoleUsers.detail.signOutButton', { name: row.name }) +
        '</button></div></form>') +

      kit.frame('<h2>' + t.html('consoleUsers.detail.revokeHeading') +
      '</h2>' +
      kit.note(t.html('consoleUsers.detail.revokeNote')) +
      '<form method="post" action="/admin/tokens">' +
        '<input type="hidden" name="action" value="revoke-user">' +
        '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
        '<input type="hidden" name="from" value="users">' +
        '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
        '<div class="formrow"><button class="danger"' +
        kit.tip(t.text('consoleUsers.detail.revokeTip')) + '>' +
        t.html('consoleUsers.detail.revokeButton', { name: row.name }) +
        '</button></div></form>') },
        // The person deleted (rcbj, 2026-11-16): the application page's
        // Remove tab, last, on a person's page.
        { id: 'utab-delete', label: t.text('consoleUsers.delete.tab'),
          html: kit.frame(UsersPage.userDeleteSection(t, key, gate,
                                                      back)) }
      ]);

    return inner;
  }

  // One session and everything issued on it. This is the answer to the question
  // the page exists for — "what does this person hold right now, and where did
  // it come from" — so the session's own facts and its tokens are drawn as one
  // block rather than as two tables somebody has to join by eye.
  //
  // Its token table is PAGED, and paged separately from every other block on
  // the page. One browser session can hold most of the five thousand tokens
  // this service remembers — a refresh grant in a loop is all it takes — so the
  // block that answers "what does this person hold right now" is the one table
  // here that can genuinely run away, and a single `page` shared with the block
  // above it would move both. Hence a page parameter named after the session
  // id: it names the block it moves, so a bookmark still moves the same session
  // after the list around it has changed, which an index into the session list
  // would not.
  /**
   * Draws one sign-on session's facts and a paged table of the tokens
   * issued on it.
   *
   * @param t - the page's translator
   * @param session - the session
   * @param tokenPage - the page of its tokens, with its paging
   * @param back - the list to return to after a revoke
   * @param params - the page's query, for the pager's links
   * @returns the block as HTML
   */
  static sessionBlock(t, session, tokenPage, back, params) {
    const nav = kit.pageNavPair('/admin/users', params, tokenPage.paging, t);
    // Binding skipped (#743) names the reason tokens the session stored.
    // pending, timedout and none stay the same "No" a session that is not
    // bound has always drawn. The tokens are data; the sentence is the
    // catalog's.
    const binding = session.deviceBound || {};
    const reasons = Array.isArray(binding.reasons)
      ? binding.reasons.join(', ') : '';
    const boundLine = binding.fact === 'skipped'
      ? t.html('consoleUsers.sessionBlock.deviceBoundSkipped',
               { reasons: reasons })
      : (binding.bound
        ? t.html('consoleUsers.sessionBlock.deviceBoundYes',
                 { alg: binding.alg || '' })
        : t.html('consoleUsers.sessionBlock.deviceBoundNo'));
    // The shortened sid is the audit filter for this session (#1332).
    const sidHref = '/admin/audit' +
      kit.queryWith({ session: session.id }, {}) + '#audit-tab-events';
    const html = '<h3>' + t.html('consoleUsers.sessionBlock.session') + ' ' +
      '<a href="' + kit.esc(sidHref) + '" title="' +
      kit.esc(t.text('consoleUsers.sessionBlock.auditTitle')) + '">' +
      kit.shortened(session.id, 12) + '</a> &mdash; ' +
      '<span class="' + (session.expired ? 'state-expired' : 'state-valid') +
      '">' +
      (session.expired ? t.html('consoleUsers.sessionBlock.expired')
                       : t.html('consoleUsers.sessionBlock.active')) +
      '</span></h3>' +
      '<table><tr><th>' + t.html('consoleUsers.sessionBlock.thSignedIn') +
      '</th><th>' + t.html('consoleUsers.sessionBlock.thLastAuth') +
      '</th><th>' + t.html('consoleUsers.sessionBlock.thExpires') +
      '</th><th>amr</th><th>acr</th>' +
      '<th>' + t.html('consoleUsers.sessionBlock.thWsfed') + '</th></tr>' +
      '<tr><td>' + kit.esc(kit.whenText(session.startedAt)) + '</td>' +
      '<td>' + kit.esc(kit.whenText(session.authTime)) +
      (session.authentications > 1 ? ' (' + session.authentications + ')' :
       '') +
      '</td>' +
      '<td>' + kit.esc(kit.whenText(session.expires)) + '</td>' +
      '<td>' + kit.esc(session.amr || '—') + '</td>' +
      '<td>' + kit.esc(session.acr || '—') + '</td>' +
      '<td>' +
      (session.wsfedRealms.length ? kit.esc(session.wsfedRealms.join(', ')) :
       '—') +
      '</td></tr></table>' +
      '<p>' + t.html('consoleUsers.sessionBlock.deviceBound') + ' ' +
      boundLine + '</p>' +
      nav.head +
      UsersPage.userTokenTable(t, tokenPage.shown, back,
        t.text('consoleUsers.sessionBlock.nothingIssued')) +
      nav.foot;
    return html;
  }

  // One user's tokens as a table. The columns are the ones that differ WITHIN a
  // user: their name and subject are the same on every row by construction and
  // are stated once above the table instead of repeated down it.
  /**
   * Draws one person's tokens as a table, with a Revoke or Restore button
   * on each token that can be revoked.
   *
   * @param t - the page's translator
   * @param records - the token records
   * @param back - the list to return to after a revoke
   * @param empty - the text of the row drawn when there are none
   * @returns the table as HTML
   */
  static userTokenTable(t, records, back, empty) {
    const rows = records.map(function (record) {
      const button = record.revocable
        ? '<form method="post" action="/admin/tokens" class="inline">' +
          '<input type="hidden" name="action" value="' +
          (record.revoked ? 'restore' : 'revoke') + '"><input ' +
          'type="hidden" name="target" value="' + kit.esc(record.jti) + '">' +
          '<input type="hidden" name="from" value="users">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<button class="' + (record.revoked ? 'secondary' : 'danger') + '">' +
          (record.revoked ? t.html('consoleUsers.userTokenTable.restore')
                          : t.html('consoleUsers.userTokenTable.revoke')) +
          '</button></form>'
        : '<span class="state-none" title="' +
          kit.esc(t.text('consoleUsers.userTokenTable.notRevocable')) +
          '">—</span>';
      return '<tr><td>' + kit.esc(record.kind) + '</td>' +
        '<td class="' + TokensPage.stateClass(record.state) + '">' +
        kit.esc(record.state) +
        '</td><td>' + kit.esc(record.grant || '—') + '</td><td>' +
        kit.esc(record.client_id || '—') + '</td><td>' +
        kit.esc(record.scope || '—') +
        '</td><td>' + (record.jkt ? 'DPoP' : 'Bearer') + '</td><td>' +
        kit.esc(kit.whenText(record.issuedAt)) + '</td><td>' +
        kit.esc(record.exp ? kit.whenText(record.exp * 1000) : '—') +
        '</td><td>' +
        kit.shortened(record.jti, 12) + '</td><td>' + button + '</td></tr>';
    }).join('');
    return '<table><tr><th>' + t.html('consoleUsers.userTokenTable.thToken') +
      '</th><th>' + t.html('consoleUsers.userTokenTable.thState') +
      '</th><th>' + t.html('consoleUsers.userTokenTable.thGrant') +
      '</th><th>' + t.html('consoleUsers.userTokenTable.thClient') +
      '</th><th>' + t.html('consoleUsers.userTokenTable.thScope') +
      '</th><th>' + t.html('consoleUsers.userTokenTable.thPresented') +
      '</th><th>' + t.html('consoleUsers.userTokenTable.thIssued') +
      '</th><th>' + t.html('consoleUsers.sessionBlock.thExpires') +
      '</th><th>jti</th><th></th></tr>' +
      (rows || '<tr><td colspan="10">' + kit.esc(empty) + '</td></tr>') +
      '</table>';
  }

  // The artifacts that are not JWTs. One table for all three kinds, with a
  // single Detail column, because an assertion's audience, a ticket's service
  // and enc-type and a credential's configuration id are each the one thing
  // worth reading about that row and giving each its own column would leave two
  // thirds of the table empty.
  /**
   * Draws one person's artifacts that are not JWTs (assertions, tickets,
   * credentials) as one table with a single Detail column.
   *
   * @param t - the page's translator
   * @param records - the artifact records
   * @returns the table as HTML
   */
  static userArtifactTable(t, records) {
    const rows = records.map(function (record) {
      // Plain text, escaped whole below as it always was.
      const detail = record.service
        ? t.text('consoleUsers.userArtifactTable.service',
                 { service: record.service }) +
          (record.etype ? ', ' + record.etype : '') +
          (record.realm ? t.text('consoleUsers.userArtifactTable.realm',
                                 { realm: record.realm }) : '')
        : (record.audience
          ? t.text('consoleUsers.userArtifactTable.audience',
                   { audience: record.audience })
          : (record.configId
            ? t.text('consoleUsers.userArtifactTable.configuration',
                     { id: record.configId })
            : ''));
      return '<tr><td>' + kit.esc(record.kind) + '</td>' +
        '<td class="' + TokensPage.stateClass(record.state) + '">' +
        kit.esc(record.state) +
        '</td><td>' + kit.esc(detail || '—') + '</td><td>' +
        (record.id ? kit.shortened(record.id, 20) : '<span ' +
          'class="state-none" title="' +
          kit.esc(t.text('consoleUsers.userArtifactTable.noIdTitle')) +
          '">—</span>') + '</td>' +
        '<td>' + kit.esc(kit.whenText(record.issuedAt)) + '</td><td>' +
        kit.esc(record.expiresAt ? kit.whenText(record.expiresAt) : '—') +
        '</td></tr>';
    }).join('');
    return '<table><tr><th>' +
           t.html('consoleUsers.userArtifactTable.thArtifact') + '</th><th>' +
           t.html('consoleUsers.userTokenTable.thState') + '</th><th>' +
           t.html('consoleUsers.userArtifactTable.thDetail') + '</th><th>' +
           t.html('consoleUsers.userArtifactTable.thIdentifier') +
           '</th><th>' + t.html('consoleUsers.userTokenTable.thIssued') +
           '</th><th>' + t.html('consoleUsers.sessionBlock.thExpires') +
           '</th></tr>' +
      (rows ||
       '<tr><td colspan="6">' + t.html('consoleUsers.userArtifactTable.none') +
       '</td></tr>') +
      '</table>';
  }

  // How they authenticated, most recent first. The whole point of the table is
  // the Method column: "sign-in screen (password)" and "AS-REQ with
  // PA-ENC-TIMESTAMP" are both authentications and only one of them checked
  // anything. Paged since #1844, ten a page: the rows are the answer's
  // `authenticationHistory`, already sliced and most recent first, and the
  // pager moves `authenticationHistoryPage`. An answer without it (a server
  // older than the console) draws `row.events` whole, as before.
  /**
   * Draws how a person authenticated, most recent first, with a note when
   * older events have been forgotten past the per-user cap.
   *
   * @param t - the page's translator
   * @param row - the person's record in the identity register
   * @param maxEvents - how many events the register keeps per person
   *   (`stats.MAX_EVENTS_PER_USER`)
   * @param params - the page's query, carried on the pager
   * @param json - the `?user=` answer
   * @returns the table as HTML
   */
  static authenticationTable(t, row, maxEvents, params?, json?) {
    const answer = json || {};
    const paged = Array.isArray(answer.authenticationHistory);
    const events = paged ? answer.authenticationHistory
                         : (row.events || []).slice().reverse();
    const nav = paged && answer.authenticationHistoryPaging
      ? kit.pageNavPair('/admin/users', params || {},
                        answer.authenticationHistoryPaging, t)
      : { head: '', foot: '' };
    const rows = events.map(function (event) {
      return '<tr><td>' + kit.esc(kit.whenText(event.at)) + '</td>' +
        '<td>' + kit.esc(event.protocol) + '</td>' +
        '<td>' + kit.esc(event.method) + '</td>' +
        '<td>' + kit.esc(event.presented) + '</td>' +
        // Where it came from (2026-09-19), linked to every audit row from
        // that address. A dash for an event recorded before events carried
        // one, or for an act that came over no socket.
        '<td>' + (event.address
          ? '<a href="/admin/audit?address=' +
            encodeURIComponent(event.address) +
            '#audit-tab-events"><code>' +
            kit.esc(event.address) + '</code></a>'
          : '<span class="state-none" title="' +
            kit.esc(t.text('consoleUsers.authenticationTable.noAddressTitle')) +
            '">—</span>') + '</td>' +
        '<td>' + kit.esc(event.amr || '—') + '</td>' +
        '<td>' + kit.esc(event.acr || '—') + '</td>' +
        '<td>' + kit.esc(event.client_id || '—') + '</td>' +
        '<td>' + (event.sessionId
          ? '<a href="' + kit.esc('/admin/audit?session=' +
            encodeURIComponent(event.sessionId) +
            '#audit-tab-events') + '" title="' +
            kit.esc(t.text(
              'consoleUsers.authenticationTable.sessionTitle')) +
            '">' + kit.shortened(event.sessionId, 10) + '</a>'
          : '—') +
        '</td><td>' + kit.esc(event.note || '') + '</td></tr>';
    }).join('');
    return nav.head + '<table><tr><th>' +
      t.html('consoleUsers.authenticationTable.thWhen') + '</th><th>' +
      t.html('consoleUsers.detail.thProtocol') + '</th><th>' +
      t.html('consoleUsers.authenticationTable.thMethod') + '</th><th>' +
      t.html('consoleUsers.userTokenTable.thPresented') + '</th><th>' +
      t.html('consoleUsers.authenticationTable.thFrom') +
      '</th><th>amr</th><th>acr</th><th>' +
      t.html('consoleUsers.userTokenTable.thClient') + '</th>' +
      '<th>' + t.html('consoleUsers.sessionBlock.session') + '</th><th>' +
      t.html('consoleUsers.authenticationTable.thNote') + '</th></tr>' +
      (rows || '<tr><td colspan="10">' +
               t.html('consoleUsers.authenticationTable.none') +
               '</td></tr>') +
      '</table>' + nav.foot +
      (row.eventsForgotten > 0
        ? kit.note(t.html('consoleUsers.authenticationTable.forgotten', {
            max: maxEvents,
            total: row.eventsForgotten + row.events.length }))
        : '');
  }

  // THE ATTEMPTS (#955), drawn as the audit log draws one row, the same
  // table the application's Authentication attempts tab uses. The columns'
  // words are the audit catalog's. The list is `authenticationEvents` and
  // not `authentications`, which is the count on the overview.
  /**
   * Draws the Authentication attempts tab from the drill-down's answer.
   *
   * @param t - the page's translator
   * @param params - the page's query, carried on the pager
   * @param json - the `?user=` answer
   * @returns the section as HTML
   */
  // THE AUTHENTICATIONS THIS TAB HAS NOTHING TO SHOW FOR (rcbj,
  // 2026-11-16): a client certificate on a request, an LDAP bind, a SCIM or
  // SPIFFE caller's credential start no session and issue nothing, so a
  // person who authenticated only that way had an empty tab that read as
  // broken. One line says how many and by what; the rows are on the
  // Authentications tab. Nothing is drawn when there are none.
  static withoutActivityLine(t, summary): string {
    const total = Number((summary && summary.total) || 0);
    if (!total) {
      return '';
    }
    const list = [].concat((summary && summary.methods) || [])
      .map(function (one) {
        return kit.esc(String(one.protocol || '') + ' ' +
                       String(one.method || '')) + ' &times;' +
               Number(one.count || 0);
      }).join(', ');
    return '<p class="sub withoutactivity">' +
      t.html('consoleUsers.detail.withoutActivity',
             { total: String(total) }) + ' ' + list + '. ' +
      t.html('consoleUsers.detail.withoutActivitySee') + '</p>';
  }

  static authenticationsSection(t, params, json) {
    const rows = [].concat(json.authenticationEvents || []);
    const paging = json.authenticationEventsPaging || { pages: 1, param:
      'authenticationsPage', noun: 'attempts', page: 1, perPage: 0,
      firstRow: 0, lastRow: 0, total: 0 };
    const logInfo = json.authenticationEventsLog ||
                    { maxEvents: 0, dropped: 0 };
    const known = json.authenticationEventsKnownActors || {};
    const nav = kit.pageNavPair('/admin/users', params, paging, t);
    const body = rows.map(function (event) {
      return AuditPage.auditRow(event, known, t);
    }).join('');
    const head = function (key) {
      return '<th>' + t.html(key) + '</th>';
    };
    return '<h3>' + t.html('consoleUsers.detail.authHeading') + '</h3>' +
      kit.note(t.html('consoleUsers.detail.authNote', {
        max: String(logInfo.maxEvents || 0),
        dropped: Number(logInfo.dropped || 0)
      })) +
      '<p class="sub"><a href="/admin/audit">' +
      t.html('consoleUsers.detail.authOpenLog') + '</a></p>' +
      nav.head +
      '<table><tr><th class="num">#</th>' +
      head('consoleAudit.when') + head('consoleAudit.category') +
      head('consoleAudit.action') + head('consoleAudit.outcome') +
      head('consoleAudit.actor') + head('consoleAudit.from') +
      head('consoleAudit.target') + head('consoleAudit.whatHappened') +
      head('consoleAudit.detail') + '</tr>' +
      (body || '<tr><td colspan="10">' +
        t.html('consoleUsers.detail.authEmpty') + '</td></tr>') +
      '</table>' + nav.foot;
  }

  // -------------------------------------------------------------------------
  // THE PERSON'S CURRENT RISK, LARGE AND IN COLOUR (#62; rcbj asked for it
  // exactly so): the first thing on their page, the level in the colour an
  // administrator reads at a glance — green, amber, red, grey for nobody
  // assessed yet — with the score, the level it came from, when it moved,
  // what moved it, and a link to the assessments behind it. No script: a
  // styled block, as every tile on this page is.
  // -------------------------------------------------------------------------
  // The statement a product deployment refuses to clear a factor without
  // (#1504). `required` is asked in both modes: it is good practice
  // anywhere, and the server is what enforces it.
  static evidenceField(t: any): string {
    return '<div class="formrow"><label>' +
      t.html('consoleUsers.mfaSection.evidenceLabel') + ' ' +
      '<input type="text" name="evidence" required minlength="8" ' +
      'maxlength="500"></label></div>';
  }

  /**
   * The risk badge's rules, for the console's stylesheet (2026-11-10).
   */
  static readonly CSS = '.risk-badge{display:flex;align-items:center;' +
    'gap:28px;margin:14px 0 18px;padding:20px 28px;border-radius:14px}' +
    '.rb-LOW{background:#188038;color:#ffffff}' +
    '.rb-MEDIUM{background:#f9ab00;color:#202124}' +
    '.rb-HIGH{background:#d93025;color:#ffffff}' +
    '.rb-UNSCORED{background:#5f6368;color:#ffffff}' +
    '.rb-UNKNOWN{background:#dadce0;color:#202124}' +
    '.rb-level{font-size:3em;font-weight:800;letter-spacing:.05em;' +
    'line-height:1}' +
    '.rb-facts{font-size:1.05em;line-height:1.5}' +
    '.rb-title{font-size:1.3em;font-weight:700}' +
    '.rb-more{margin-top:6px}' +
    '.rb-more a{color:inherit;font-weight:600}';

  static riskBadge(t: any, standing: any): string {
    const level = standing ? String(standing.level || 'UNSCORED')
                           : 'UNKNOWN';
    // The level's colours are `.risk-badge.rb-LOW` and the rest in the
    // console's stylesheet (`UsersPage.CSS`), not a `style=""`: the policy
    // allows no inline style (2026-11-10).
    const known = ['LOW', 'MEDIUM', 'HIGH', 'UNSCORED', 'UNKNOWN'];
    const tone = known.indexOf(level) >= 0 ? level : 'UNKNOWN';
    const when = function (ms: number): string {
      return ms ? new Date(ms).toISOString().replace('T', ' ').slice(0, 16) +
                  ' UTC' : '';
    };
    const facts = standing
      ? t.html('consoleUsers.riskBadge.score',
               { score: Number(standing.score).toPrecision(3) }) +
        (standing.previousLevel ? ' &middot; ' +
          t.html('consoleUsers.riskBadge.was',
                 { level: standing.previousLevel }) : '') +
        (standing.crossedAt ? ' &middot; ' +
          t.html('consoleUsers.riskBadge.since',
                 { when: when(standing.crossedAt) }) : '') +
        (standing.reason ? '<br>' + t.html('consoleUsers.riskBadge.because',
                                           { reason: standing.reason }) : '')
      : t.html('consoleUsers.riskBadge.notAssessed');
    return '<div class="risk-badge rb-' + tone + '">' +
      '<div class="rb-level">' + kit.esc(level) + '</div>' +
      '<div class="rb-facts"><div class="rb-title">' +
      t.html('consoleUsers.riskBadge.current') +
      '</div>' + facts +
      '<div class="rb-more"><a ' +
      'href="' + kit.esc(standing && standing.subject
        ? '/admin/risk?subject=' + encodeURIComponent(standing.subject) +
          '#risk-assessments'
        : '/admin/risk') + '">' + t.html('consoleUsers.riskBadge.assessments') +
      '</a></div>' +
      '</div></div>';
  }

  // The whole section, as HTML and as the object that goes into ?format=json.
  // Both come out of one call so that the page and the JSON cannot disagree
  // about what the directory holds, which is the same rule /admin/ldap/*
  // follows for its own five views.
  //
  // `row` is the user record: it is what tells a missing entry apart from an
  // entry that was never going to exist. Four of the five reasons for an
  // absence are facts about the USER rather than about the directory — a client
  // is not a person, an LDAP bind presents a DN and not a user name, an
  // identity that only ever appeared as the subject of something never
  // authenticated at all — and a section that said only "not found" would send
  // a reader to look for a bug in the directory.
  /**
   * Draws the user page's section on this person's LDAP entry, or why
   * there is none, with the directory listeners' state.
   *
   * @param t - the page's translator
   * @param row - the person's record in the identity register
   * @param info - the answer's `ldap`: the directory's report on their entry,
   *   null when no directory is loaded
   * @param subject - the answer's `subject`
   * @returns the section as HTML
   */
  static ldapObjectSection(t, row, info, subject) {
    const heading = '<h2>' + t.html('consoleUsers.ldapObjectSection.heading') +
      '</h2>';
    if (!info) {
      return heading +
        kit.note(t.html('consoleUsers.ldapObjectSection.noDirectory'));
    }
    const link = kit.note('<a href="/admin/ldap/service">' +
      t.html('consoleGroups.groupsLinks.service') + '</a> &middot; ' +
      '<a href="/admin/ldap/directory">' +
      t.html('consoleGroups.groupsLinks.directory') + '</a> &middot; ' +
      '<a href="/admin/ldap/directory?format=json">' +
      t.html('consoleGroups.groupsLinks.json') + '</a>.');
    // Said on every branch, including the ones with an entry: the entry can be
    // there and the socket down, and a reader who trusts this page to mean "an
    // LDAP client can fetch this" needs to know which.
    const listener = GroupsPage.directoryListenerWarning(t, info,
      GroupsPage.ENTRY_SUBJECT);
    // The other entries are markup (each in its <code>), so the sentence is
    // a message before them and one after.
    const alsoNamed = info.alsoNamed.length
      ? kit.note(t.html(info.alsoNamed.length === 1
          ? 'consoleUsers.ldapObjectSection.alsoNamedOne'
          : 'consoleUsers.ldapObjectSection.alsoNamedMany',
          { count: info.alsoNamed.length }) +
        kit.codeList(info.alsoNamed) +
        t.html('consoleUsers.ldapObjectSection.alsoNamedRest'))
      : '';

    if (!info.found) {
      // Why not, in the order that makes the first true one the real answer.
      // The DN is quoted with it, EXCEPT where the identity is an LDAP bind DN
      // — there the name this console files the person under is itself a DN, so
      // the place an entry would have gone is `uid=<a whole DN>,ou=users,...`,
      // and leading with that reads as a malformed directory rather than as the
      // explanation that follows it.
      let because;
      let intro = t.html('consoleUsers.ldapObjectSection.noEntry',
                         { dn: info.dn });
      if (!info.autoCreateUsers) {
        because = t.html('consoleUsers.ldapObjectSection.autoCreateOff');
      } else if (row.isClient) {
        because = t.html('consoleUsers.ldapObjectSection.isClient');
      } else if (!row.authenticated) {
        because = t.html('consoleUsers.ldapObjectSection.neverAuthenticated');
      } else if (row.protocols.length === 1 &&
                 row.protocols[0].protocol === 'ldap') {
        intro = t.html('consoleUsers.ldapObjectSection.nothingSeeded');
        because = t.html('consoleUsers.ldapObjectSection.ldapBind',
                         { usersDn: info.usersDn });
      } else if (info.full) {
        because = t.html('consoleUsers.ldapObjectSection.full',
                         { max: info.maxEntries });
      } else {
        because = t.html('consoleUsers.ldapObjectSection.gone');
      }
      return heading + listener +
        kit.note(intro + ' ' + because) + alsoNamed + link;
    }

    const entry = info.entry;

    const html = heading + listener +
      kit.note(t.html('consoleUsers.ldapObjectSection.entryNote',
                      { port: info.port, dn: entry.dn })) +
      '<table><tr><th>DN</th><th>' +
      t.html('consoleGroups.body.thOrigin') + '</th><th>' +
      t.html('consoleGroups.detail.thCreated') + '</th><th>' +
      t.html('consoleGroups.body.thModified') + '</th></tr><tr><td><code>' +
      kit.esc(entry.dn) + '</code></td>' +
      '<td>' + kit.esc(entry.origin) + '</td>' +
      '<td><code>' + kit.esc(entry.createdAt) + '</code></td>' +
      '<td><code>' + kit.esc(entry.modifiedAt) + '</code></td></tr></table>' +
      // THE SUBJECT (2026-09-14), which is no longer derivable from the name:
      // what every token issued to this person carries in `sub`.
      '<p>' + t.html('consoleUsers.ldapObjectSection.subject', {
        subject: subject || t.text('consoleUsers.ldapObjectSection.none') }) +
      '</p>' +
      kit.note(t.html('consoleUsers.ldapObjectSection.subjectNote')) +
      kit.note(t.html('consoleUsers.ldapObjectSection.timestamps')) +
      GroupsPage.attributeTable(entry, t) +
      kit.note(t.html('consoleUsers.ldapObjectSection.attributesNote')) +
      alsoNamed + link;

    return html;
  }

  /**
   * Draws the user page's section on what a person can sign in with and
   * their second factors: authenticator app, security keys, recovery code
   * counts, app passwords, devices, self-issued IDs and verifications.
   *
   * Recovery codes are shown as counts, never as codes.
   *
   * @param t - the page's translator
   * @param row - the person's record in the identity register
   * @param key - the person's key
   * @param state - the gate state; `write` draws the controls
   * @param back - the list to return to after an action
   * @param data - `page.mfa` from the person's management API answer
   * @returns the Credentials pieces. `factors` is this pane.
   *   `keyCertificates` is stored certificates, message-signing and TLS
   *   client certificates, drawn on Key pairs. `selfIssued` is self-issued
   *   IDs and published DIDs. `hotp` and `yubi` (#2052) are the one-time
   *   code token and the YubiKey OTP, drawn on their own sub-tabs. With no
   *   credential store the note is on `factors` and the rest are empty.
   */
  static mfaSection(t, row, key, state, back, data) {
    const heading = '<h2 id="second-factors">' +
                    t.html('consoleUsers.mfaSection.heading') + '</h2>';
    if (!data.storable) {
      // The same three pieces as the stored case, so a caller never has
      // to tell a missing store from a drawn one by the type.
      return {
        factors: kit.frame(heading +
          kit.note(t.html('consoleUsers.mfaSection.noStore'))),
        hotp: '',
        yubi: '',
        keyCertificates: '',
        selfIssued: ''
      };
    }

    const mech = data.mech;
    const totpLive = data.totp;
    const keyLive = data.webauthn;
    const recoveryLive = data.recovery;
    // EVERY KEY, IN ONE LIST (#1135). Until then the keys were split by
    // their stored role, `mfa` and `primary`; a key carries none now, and
    // whether one may sign them in on its own or answer the second step is
    // the realm's to say at each sign-in — `mech.primaryKeys` and
    // `mech.mfaKeys` are the same keys counted by those uses.
    const allKeys = (mech.keys || []).slice();
    const carryBack = '<input type="hidden" name="back" value="' +
                      kit.esc(back) +
                      '"><input ' +
                      'type="hidden" name="from" value="users">';

    // WHAT THEY CAN GET IN WITH, first and on its own, because it is the
    // question underneath the other two: a person with no password and no
    // passkey the realm lets sign them in cannot sign in at all, however
    // much is enrolled on them, and
    // an operator reading a long list of second factors on such an account
    // would otherwise draw exactly the wrong conclusion.
    // The second factor the sign-in screen asks for is one word of a
    // `select`, so each sentence stays whole for a translator.
    const whatTh = '<table class="key"><tr><th>' +
      t.html('consoleUsers.mfaSection.thWhat') + '</th><th>' +
      t.html('consoleUsers.mfaSection.thAnswer') + '</th></tr>';
    const wayIn = whatTh +
      '<tr><th>' + t.html('consoleUsers.mfaSection.password') + '</th><td>' +
      (mech.password
        ? '<span class="state-valid">' + t.html('consoleUsers.mfaSection.set') +
          '</span>' + t.html('consoleUsers.mfaSection.passwordSet')
        : '<span class="state-none">' +
          t.html('consoleUsers.secondFactorCell.none') + '</span>') +
      '</td></tr>' +
      '<tr><th>' + t.html('consoleUsers.mfaSection.passkeysHeld') +
      '</th><td>' + (allKeys.length
        ? '<span class="state-valid">' + kit.esc(String(allKeys.length)) +
          '</span>' + (mech.primaryKeys > 0
            ? t.html('consoleUsers.mfaSection.passkeysNote')
            : t.html('consoleUsers.mfaSection.passkeysNotWayIn'))
        : '<span class="state-none">' +
          t.html('consoleUsers.secondFactorCell.none') + '</span>') +
      '</td></tr>' +
      '<tr><th>' + t.html('consoleUsers.mfaSection.canSignIn') +
      '</th><td>' + (mech.usable
        ? '<span class="state-valid">' + t.html('consoleUsers.mfaSection.yes') +
          '</span>'
        : '<strong class="state-expired">' +
          t.html('consoleUsers.mfaSection.noCaps') + '</strong>' +
          t.html('consoleUsers.mfaSection.cannotSignIn')) + '</td></tr>' +
      '<tr><th>' + t.html('consoleUsers.mfaSection.demanded') + '</th><td>' +
      (mech.mfaRequired
        ? '<span class="state-valid">' + t.html('consoleUsers.mfaSection.yes') +
          '</span>' + t.html('consoleUsers.mfaSection.asksFor', {
            factor: mech.secondFactor === 'webauthn'
              ? (mech.totp ? 'webauthnOrTotp' : 'webauthn')
              : (mech.secondFactor === 'totp' ? 'totp'
                : (mech.secondFactor === 'email-link' ? 'emailLink'
                                                       : 'emailCode')) })
        : '<span class="state-none">' + t.html('consoleUsers.mfaSection.no') +
          '</span>' + t.html('consoleUsers.mfaSection.notDemanded')) +
          '</td></tr>' +
      '</table>';

    // --- the authenticator app -----------------------------------------------
    const d: any = mech.totpDetail || {};
    const totpChanged = (d.digits && d.digits !== totpLive.digits) ||
      (d.period && d.period !== totpLive.period) ||
      (d.algorithm && d.algorithm !== totpLive.algorithm);
    const totpBlock = '<h3>' + t.html('consoleUsers.mfaSection.totpHeading') +
      '</h3>' +
      (!mech.totp
        ? kit.note('<strong>' + t.html('consoleUsers.mfaSection.noneEnrolled') +
          '</strong> ' +
          (totpLive.enabled
            ? t.html('consoleUsers.mfaSection.totpSelf')
            : t.html('consoleUsers.mfaSection.totpOffBefore') +
              '<a href="/admin/policies#authn">' +
              t.html('consoleUsers.mfaSection.policies') + '</a>' +
              t.html('consoleUsers.mfaSection.totpOffMiddle') + '<a ' +
              'href="/admin/totp">TOTP MFA</a>' +
              t.html('consoleUsers.mfaSection.totpOffAfter')))
        : (!mech.totpUsable
            ? kit.warn(t.html('consoleUsers.mfaSection.totpUnreadable', {
                why: d.why ||
                  t.text('consoleUsers.secondFactorCell.unusable') }))
            : whatTh +
              '<tr><th>' + t.html('consoleUsers.mfaSection.code') +
              '</th><td>' + t.html('consoleUsers.mfaSection.codeParams', {
                digits: String(d.digits || 6),
                algorithm: String(d.algorithm || 'SHA1')
                  .replace(/^SHA/, 'SHA-'),
                period: String(d.period || 30) }) +
              '<a href="/admin/totp">' +
              t.html('consoleUsers.mfaSection.theSettings') + '</a>' +
              t.html('consoleUsers.mfaSection.codeParamsAfter') +
                (totpChanged
                  ? t.html('consoleUsers.mfaSection.totpDiffers', {
                      digits: String(totpLive.digits),
                      algorithm: String(totpLive.algorithm)
                        .replace(/^SHA/, 'SHA-'),
                      period: String(totpLive.period) })
                  : '') + '</td></tr>' +
              '<tr><th>' + t.html('consoleUsers.mfaSection.skew') +
              '</th><td>' + t.html('consoleUsers.mfaSection.skewNote',
                                   { window: String(totpLive.window) }) +
              '</td></tr><tr><th>' +
              t.html('consoleUsers.mfaSection.sharedSecret') + '</th><td>' +
              (d.sealed
                ? '<span class="state-valid">' +
                  t.html('consoleUsers.mfaSection.sealed') + '</span>' +
                  t.html('consoleUsers.mfaSection.sealedBefore') + '<a ' +
                  'href="/admin/ldap/directory">' +
                  t.html('consoleUsers.mfaSection.directoryPage') + '</a>' +
                  t.html('consoleUsers.mfaSection.showsCiphertext')
                : t.html('consoleUsers.mfaSection.inTheClear')) +
                  '</td></tr>' +
              '<tr><th>' + t.html('consoleUsers.mfaSection.enrolled') +
              '</th><td>' +
                kit.esc(d.enrolledAt ? kit.whenText(d.enrolledAt) :
                         t.text('consoleUsers.mfaSection.notRecorded')) +
                '</td></tr>' +
              '<tr><th>' + t.html('consoleUsers.mfaSection.lastCode') +
              '</th><td>' +
                kit.esc(d.lastUsedAt ? kit.whenText(d.lastUsedAt)
                                     : t.text('consoleUsers.body.never')) +
                t.html('consoleUsers.mfaSection.lastCodeNote') +
                '</td></tr></table>')) +
      (mech.totp && state.write
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="clear-totp">' +
          UsersPage.evidenceField(t) +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          carryBack +
          '<div class="formrow"><button class="danger" title="' +
          kit.esc(t.text('consoleUsers.mfaSection.clearTotpTitle')) +
          '">' + t.html('consoleUsers.mfaSection.clearTotp') +
          '</button></div></form>' +
          kit.note(t.html('consoleUsers.mfaSection.clearTotpNote'))
        : (mech.totp
            ? kit.note(t.html('consoleUsers.mfaSection.clearingNeedsWrite'))
            : ''));
    // THE ONE-TIME CODE TOKEN (#1955 P4): how it was provisioned, when it
    // was last used, and Clear, under the same evidence rule as the app.
    // On the person's OATH tokens sub-tab since #2052, beside the tokens
    // assigned to them.
    const hotpBlock =
      (mech.hotp
        ? '<h3>' + t.html('consoleUsers.mfaSection.hotpHeading') + '</h3>' +
          '<table class="kv"><tr><th>' +
          t.html('consoleUsers.mfaSection.hotpSource') + '</th><td>' +
          (mech.hotpDetail && mech.hotpDetail.source === 'pskc-import'
            ? t.html('consoleUsers.mfaSection.hotpImported', {
                serial: String(mech.hotpDetail.serial || ''),
                vendor: String(mech.hotpDetail.vendor || '') })
            : t.html('consoleUsers.mfaSection.hotpEnrolled')) +
          (mech.hotpUsable ? '' : ' <strong>' +
            t.html('consoleUsers.mfaSection.hotpUnusable') + '</strong>') +
          '</td></tr><tr><th>' +
          t.html('consoleUsers.mfaSection.lastCode') + '</th><td>' +
          kit.esc(mech.hotpDetail && mech.hotpDetail.lastUsedAt
            ? kit.whenText(mech.hotpDetail.lastUsedAt)
            : t.text('consoleUsers.body.never')) + '</td></tr></table>' +
          (state.write
            ? '<form method="post" action="/admin/users">' +
              '<input type="hidden" name="action" value="clear-hotp">' +
              UsersPage.evidenceField(t) +
              '<input type="hidden" name="user" value="' + kit.esc(key) +
              '">' + carryBack +
              '<div class="formrow"><button class="danger">' +
              t.html('consoleUsers.mfaSection.clearHotp') +
              '</button></div></form>'
            : kit.note(t.html('consoleUsers.mfaSection.clearingNeedsWrite')))
        : '');
    // A YUBIKEY OTP (#1955 P5): the public identity and how it was
    // provisioned. The AES key is never on this page. Clear is the same
    // evidence rule as the one-time code token. On the person's YubiKey OTP
    // sub-tab since #2052.
    const yubiBlock =
      (mech.yubi
        ? '<h3>' + t.html('consoleUsers.mfaSection.yubiHeading') + '</h3>' +
          '<table class="kv"><tr><th>' +
          t.html('consoleUsers.mfaSection.yubiSource') + '</th><td>' +
          (mech.yubiDetail && mech.yubiDetail.source === 'csv-import'
            ? t.html('consoleUsers.mfaSection.yubiImported', {
                serial: String(mech.yubiDetail.serial || '') })
            : t.html('consoleUsers.mfaSection.yubiEnrolled')) +
          (mech.yubiUsable ? '' : ' <strong>' +
            t.html('consoleUsers.mfaSection.yubiUnusable') + '</strong>') +
          '</td></tr><tr><th>' +
          t.html('consoleUsers.mfaSection.yubiPublicId') + '</th><td>' +
          kit.esc((mech.yubiDetail && mech.yubiDetail.publicId) || '—') +
          '</td></tr><tr><th>' +
          t.html('consoleUsers.mfaSection.lastCode') + '</th><td>' +
          kit.esc(mech.yubiDetail && mech.yubiDetail.lastUsedAt
            ? kit.whenText(mech.yubiDetail.lastUsedAt)
            : t.text('consoleUsers.body.never')) + '</td></tr></table>' +
          (state.write
            ? '<form method="post" action="/admin/users">' +
              '<input type="hidden" name="action" value="clear-yubi">' +
              UsersPage.evidenceField(t) +
              '<input type="hidden" name="user" value="' + kit.esc(key) +
              '">' + carryBack +
              '<div class="formrow"><button class="danger">' +
              t.html('consoleUsers.mfaSection.clearYubi') +
              '</button></div></form>'
            : kit.note(t.html('consoleUsers.mfaSection.clearingNeedsWrite')))
        : '');

    // --- passkeys
    // --------------------------------------------------------
    // PASSKEYS (#470): the person's own page groups them as *passkeys on
    // your devices* and *passkeys on security keys*, and this table says
    // which beside each, with the name the portal draws (the label, else the
    // provider's or the group's), the provider, when it was last used and
    // the backup state — and a Rename for Admin Write, through the same
    // `renameKey()` the person's own Rename calls (rcbj's decision D).
    const keyRow = function (one) {
      const backup = one.backupEligible === true
        ? (one.backupState === true
          ? t.text('consoleUsers.mfaSection.backedUp')
          : t.text('consoleUsers.mfaSection.notBackedUp'))
        : (one.backupEligible === false
          ? t.text('consoleUsers.mfaSection.deviceBound') : '—');
      return '<tr><td>' +
        kit.esc(one.name || one.label ||
                t.text('consoleUsers.mfaSection.passkey')) +
        (one.provider && one.provider !== one.name
          ? '<div class="note">' + kit.esc(one.provider) + '</div>' : '') +
        // The device serial an enterprise attestation named (#532).
        (one.deviceSerial
          ? '<div class="note">' +
            t.html('consoleUsers.mfaSection.serial',
                   { serial: one.deviceSerial }) +
            '</div>' : '') +
        // A LEGACY U2F KEY (#1955 P7): imported, not registered here, and
        // so a second factor only; and the credProtect level a key
        // reported at registration.
        (one.appid
          ? '<div class="note">' +
            t.html('consoleUsers.mfaSection.importedU2f',
                   { appid: one.appid }) + '</div>' : '') +
        (one.credProtect
          ? '<div class="note">' +
            t.html('consoleUsers.mfaSection.credProtectLevel',
                   { level: String(one.credProtect) }) + '</div>' : '') +
        // A LATER REGISTRATION MAY HAVE REPLACED IT ON ITS AUTHENTICATOR
        // (#1101): Clear key, below, removes the row.
        (one.possiblyReplaced
          ? '<div class="note">' +
            t.html('consoleUsers.mfaSection.possiblyReplaced', {
              day: new Date(Number(one.possiblyReplaced.at) || 0)
                .toISOString().slice(0, 10) }) + '</div>' : '') +
        (state.write
          ? '<details><summary>' + t.html('consoleUsers.mfaSection.rename') +
            '</summary>' +
            '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="rename-key">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
            '<input type="hidden" name="credentialId" value="' +
            kit.esc(one.credentialId || '') + '">' + carryBack +
            '<input type="text" name="label" maxlength="60" value="' +
            kit.esc(one.name || one.label || '') + '" aria-label="' +
            kit.esc(one.name
              ? t.text('consoleUsers.mfaSection.newNameFor',
                       { name: one.name })
              : t.text('consoleUsers.mfaSection.newNameForThis')) + '">' +
            '<button>' + t.html('consoleUsers.mfaSection.save') +
            '</button></form></details>'
          : '') + '</td>' +
        '<td>' + kit.esc(one.group === 'security-key'
          ? t.text('consoleUsers.mfaSection.onSecurityKey')
          : t.text('consoleUsers.mfaSection.onDevices')) +
        // WHETHER IT SIGNS IN WITH NO USERNAME (#474), from the view, whose
        // sentence is drawn as it comes after the translated lead. Under
        // the device grouping since #1135, when the Role column it sat in
        // went: a key has no role, and this is about the authenticator.
        (one.withoutUsername
          ? '<div class="note">' +
            kit.esc(t.text('consoleUsers.mfaSection.withoutUsername',
                           { text: one.withoutUsername.text })) +
            '</div>' : '') + '</td>' +
        // `kit.shortened()` EMITS ITS OWN `<code title=…>` AND ESCAPES THE
        // TEXT, so there is neither a kit.esc() nor a wrapper here. The first
        // version had both, and the cell rendered the literal characters
        // `<code title=…>`.
        '<td>' + kit.shortened(one.credentialId || '', 24) + '</td>' +
        '<td class="num">' + kit.esc(String(one.signCount || 0)) + '</td>' +
        // THE SIGNATURE ALGORITHM (2026-10-01): the one this key signs with,
        // and so the one every sign-in with it is verified with.
        '<td>' + UsersPage.algorithmCell(t, one.algorithm) +
        // A CLASSICAL KEY THE PERSON'S PROFILE NO LONGER LETS SIGN THEM IN
        // (#718): the refusal's own sentence, which stays English (#539).
        (one.postQuantumRefused
          ? '<div class="note state-invalid passkey-post-quantum-refused">' +
            kit.esc(one.postQuantumRefused) + '</div>' : '') + '</td>' +
        '<td>' + UsersPage.attestationCell(t, one.attestation, one.aaguid) +
        // WHAT ITS ATTESTATION WAS SIGNED WITH (#941), leaf to anchor.
        UsersPage.attestationAlgorithmsText(t, one.attestationAlgorithms) +
        UsersPage.attestationEvidenceLink(t, key, one) +
        '</td>' +
        '<td>' + kit.esc(backup) +
        (Array.isArray(one.transports) && one.transports.length
          ? '<div class="note">' + kit.esc(one.transports.join(', ')) +
            '</div>'
          : '') + '</td>' +
        '<td>' +
        kit.esc(one.enrolledAt ? kit.whenText(one.enrolledAt) : '—') +
        '</td><td>' +
        kit.esc(one.lastUsedAt ? kit.whenText(one.lastUsedAt)
                               : t.text('consoleUsers.body.never')) +
        '</td><td>' + (state.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="clear-key">' +
            UsersPage.evidenceField(t) +
            '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
            '<input type="hidden" name="credentialId" value="' +
            kit.esc(one.credentialId || '') + '">' + carryBack +
            '<button class="danger" title="' +
            kit.esc(t.text('consoleUsers.mfaSection.removeKeyTitle')) + '">' +
            t.html('consoleUsers.mfaSection.remove') + '</button></form>' +
            (keyLive.enabled && !one.algorithm.postQuantum
              ? '<form method="post" action="/admin/users" ' +
                'data-admin-passkey-upgrade="true">' +
                '<input type="hidden" name="action" ' +
                'value="begin-passkey-upgrade">' +
                '<input type="hidden" name="user" value="' +
                kit.esc(key) + '"><input type="hidden" ' +
                'name="credentialId" value="' +
                kit.esc(one.credentialId || '') + '"><button title="' +
                kit.esc(t.text('consoleUsers.mfaSection.enrolTitle')) +
                '">' + t.html('consoleUsers.mfaSection.upgrade') +
                '</button></form>' : '')
          : '') + '</td></tr>';
    };
    // NO ROLE IS SENT (#1135): the enrolment asks nothing but the key.
    const adminEnrol = state.write && keyLive.enabled
      ? '<form method="post" action="/admin/users" ' +
        'data-admin-passkey-enrolment="true"><input type="hidden" ' +
        'name="action" value="begin-passkey-enrolment">' +
        '<input type="hidden" name="user" value="' + kit.esc(key) +
        '">' +
        '<button title="' + kit.esc(t.text('consoleUsers.mfaSection.enrolTitle')) +
        '">' + t.html('consoleUsers.mfaSection.enrol') +
        '</button><p class="note">' +
        t.html('consoleUsers.mfaSection.enrolTitle') + '</p></form>' : '';
    // A LEGACY U2F CREDENTIAL IMPORTED BY VALUE (#1955 P7), drawn only where
    // the realm permits an AppID (`webauthn.u2fAppIds`, empty by default):
    // the four values a U2F relying party kept, and the AppID chosen from
    // the permitted ones. `POST /admin-api/users/import-u2f-key` is the door.
    const legacyAppIds: string[] = ((mech.policy || {}).legacyAppIds || [])
      .map(String);
    const u2fImport = state.write && keyLive.enabled && legacyAppIds.length
      ? '<details><summary>' +
        t.html('consoleUsers.mfaSection.importU2f') + '</summary>' +
        '<form method="post" action="/admin/users">' +
        '<input type="hidden" name="action" value="import-u2f-key">' +
        '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
        carryBack +
        '<p><label>' + t.html('consoleUsers.mfaSection.importU2fAppId') +
        ' <select name="appId">' + legacyAppIds.map(function (one) {
          return '<option value="' + kit.esc(one) + '">' + kit.esc(one) +
                 '</option>';
        }).join('') + '</select></label></p>' +
        '<p><label>' + t.html('consoleUsers.mfaSection.importU2fKeyHandle') +
        ' <input type="text" name="keyHandle" required ' +
        'autocomplete="off"></label></p>' +
        '<p><label>' + t.html('consoleUsers.mfaSection.importU2fPublicKey') +
        ' <input type="text" name="publicKey" required ' +
        'autocomplete="off"></label></p>' +
        '<p><label>' + t.html('consoleUsers.mfaSection.importU2fCounter') +
        ' <input type="text" name="counter" inputmode="numeric" ' +
        'value="0"></label></p>' +
        '<p><label>' + t.html('consoleUsers.mfaSection.importU2fLabel') +
        ' <input type="text" name="label" maxlength="60"></label></p>' +
        '<button>' + t.html('consoleUsers.mfaSection.importU2fButton') +
        '</button>' +
        kit.note(t.html('consoleUsers.mfaSection.importU2fNote')) +
        '</form></details>' : '';
    const keysBlock = '<h3>' + t.html('consoleUsers.mfaSection.keysHeading') +
      '</h3>' +
      (allKeys.length
        ? '<table><tr><th>' + t.html('consoleUsers.mfaSection.thName') +
          '</th><th>' + t.html('consoleUsers.mfaSection.thWhere') +
          '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.thCredentialId') +
          '</th>' +
          '<th class="num">' + t.html('consoleUsers.mfaSection.thSignCount') +
          '</th><th>' + t.html('consoleUsers.mfaSection.thAlgorithm') +
          '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.thAttestation') +
          '</th><th>' + t.html('consoleUsers.mfaSection.thBackup') +
          '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.thCreated') + '</th><th>' +
          t.html('consoleUsers.mfaSection.thLastUsed') +
          '</th><th></th></tr>' +
          allKeys.map(keyRow).join('') + '</table>' +
          kit.note(t.html('consoleUsers.mfaSection.signCountNote'))
        : kit.note('<strong>' +
          t.html('consoleUsers.mfaSection.noneRegistered') +
          '</strong> ' +
          (keyLive.enabled
            ? t.html('consoleUsers.mfaSection.keysSelf')
            : t.html('consoleUsers.mfaSection.keysOffBefore') + '<a ' +
              'href="/admin/webauthn">WebAuthn</a>' +
              t.html('consoleUsers.mfaSection.keysOffAfter')))) +
      (allKeys.length && !state.write
        ? kit.note(t.html('consoleUsers.mfaSection.keysNeedWrite')) :
          '') +
      kit.note(t.html('consoleUsers.mfaSection.realmAllows', {
        primary: keyLive.primaryAllowed ? 'yes' : 'no',
        mfa: keyLive.mfaAllowed ? 'yes' : 'no',
        max: String(keyLive.maxKeysPerPerson) }) +
      '<a href="/admin/webauthn">WebAuthn</a>' +
      t.html('consoleUsers.mfaSection.realmAllowsAfter')) + adminEnrol +
      u2fImport;

    // --- the recovery codes
    // --------------------------------------------------- **THE COUNTS AND
    // NEVER THE CODES**, which is why this block reads `mech.backupCodes` — a
    // status object — and there is no call anywhere in this console to the
    // codes themselves. There is no such door anywhere any more — a set is
    // stored as scrypt hashes since 2026-09-11 — and an administrative door
    // that showed somebody's recovery codes would hand a working second factor
    // to whoever holds Admin Read, which is the same refusal this page already
    // makes about enrolling an authenticator app from here. The person's own
    // `/portal/mfa` is the only reader.
    const b = mech.backupCodes || { present: false, total: 0, remaining: 0 };
    const recoveryBlock = '<h3>' +
      t.html('consoleUsers.mfaSection.recoveryHeading') + '</h3>' +
      (!b.present
        ? kit.note('<strong>' + t.html('consoleUsers.mfaSection.noneIssued') +
          '</strong> ' +
          (recoveryLive.enabled
            ? t.html('consoleUsers.mfaSection.recoveryAuto')
            : t.html('consoleUsers.mfaSection.recoveryOffBefore') +
              '<a href="/admin/policies#authn">' +
              t.html('consoleUsers.mfaSection.policies') + '</a>' +
              t.html('consoleUsers.mfaSection.recoveryOffMiddle') + '<a ' +
              'href="/admin/backup-codes">' +
              t.html('consoleUsers.mfaSection.recoveryCodes') + '</a>' +
              t.html('consoleUsers.mfaSection.recoveryOffAfter')))
        : (!b.usable
            ? kit.warn(t.html('consoleUsers.mfaSection.recoveryUnreadable', {
                why: b.why ||
                  t.text('consoleUsers.mfaSection.setUnusable') }))
            : whatTh +
              '<tr><th>' + t.html('consoleUsers.mfaSection.unused') +
              '</th><td>' +
                (b.remaining === 0
                  ? '<strong class="state-revoked">0</strong>' +
                    t.html('consoleUsers.mfaSection.allUsed',
                           { total: String(b.total) })
                  : (b.remaining <= 3
                      // `state-expired` is this console's AMBER, despite the
                      // name — see the stylesheet. Nearly out is a warning and
                      // not a failure, which is exactly what that colour says
                      // everywhere else on this page.
                      ? '<span class="state-expired">' +
                        kit.esc(String(b.remaining)) +
                        '</span>' +
                        t.html('consoleUsers.mfaSection.nearlyOut',
                               { total: String(b.total) })
                      : '<span class="state-valid">' +
                        kit.esc(String(b.remaining)) +
                        '</span>' +
                        t.html('consoleUsers.mfaSection.ofTotal',
                               { total: String(b.total) }))) +
                '</td></tr>' +
              '<tr><th>' + t.html('consoleUsers.mfaSection.issued') +
              '</th><td>' +
                kit.esc(b.generatedAt ? kit.whenText(b.generatedAt) :
                         t.text('consoleUsers.mfaSection.notRecorded')) +
                t.html('consoleUsers.mfaSection.issuedOnce') + '</td></tr>' +
              '<tr><th>' + t.html('consoleUsers.mfaSection.lastUsed') +
              '</th><td>' +
                kit.esc(b.lastUsedAt ? kit.whenText(b.lastUsedAt)
                                     : t.text('consoleUsers.body.never')) +
                '</td></tr>' +
              '<tr><th>' + t.html('consoleUsers.mfaSection.stored') +
              '</th><td>' + (b.sealed
                ? '<span class="state-valid">' +
                  t.html('consoleUsers.mfaSection.encrypted') + '</span>' +
                  t.html('consoleUsers.mfaSection.encryptedBefore') + '<a ' +
                  'href="/admin/ldap/directory">' +
                  t.html('consoleUsers.mfaSection.directoryPage') + '</a>' +
                  t.html('consoleUsers.mfaSection.showsCiphertext')
                : t.html('consoleUsers.mfaSection.asShown')) +
                t.html('consoleUsers.mfaSection.notHashed') +
                '</td></tr></table>' +
              kit.note(t.html('consoleUsers.mfaSection.neverShown')))) +
      (b.present && state.write
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="clear-backup-codes">' +
          UsersPage.evidenceField(t) +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          carryBack +
          '<div class="formrow"><button class="danger" title="' +
          kit.esc(t.text('consoleUsers.mfaSection.clearCodesTitle')) +
          '">' + t.html('consoleUsers.mfaSection.clearCodes') +
          '</button></div></form>' +
          kit.note(t.html('consoleUsers.mfaSection.clearCodesNote'))
        : (b.present
            ? kit.note(t.html('consoleUsers.mfaSection.clearingNeedsWrite'))
            : ''));

    // --- app passwords (#101, 2026-09-22) ---------------------------------
    // WHAT THIS PERSON USES AT THE FIVE DOORS THAT TAKE ONLY A PASSWORD. The
    // list — name, id, scope, made, last used, never a hash — with a Revoke
    // per row, and a form that makes one and answers it ONCE on the page
    // `usersPost()` draws. `POST /admin-api/users/create-app-password` and
    // `revoke-app-password` are the same two acts (rule 7), and `GET
    // /admin-api/users/app-passwords` is this list, paged.
    const held = data.appPasswords;
    const doorsView = data.doors;
    const appRow = function (one) {
      return '<tr><td>' + kit.esc(one.name) + '</td><td><code>' +
        kit.esc(one.id) + '</code></td><td>' +
        kit.esc((one.doorLabels || one.doors).join(', ')) + '</td><td>' +
        kit.esc(one.createdAt ? kit.whenText(one.createdAt) : '—') +
        (one.createdBy
          ? t.html('consoleUsers.mfaSection.by', { who: one.createdBy })
          : '') +
        '</td><td>' +
        kit.esc(one.lastUsedAt ? kit.whenText(one.lastUsedAt) +
                 (one.lastUsedDoor ? ' (' + one.lastUsedDoor + ')' : '')
                 : t.text('consoleUsers.body.never')) + '</td><td>' +
        (state.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="revoke-app-password">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="id" value="' + kit.esc(one.id) +
            '"><input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><button class="danger" type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.revokeAppTip')) + '>' +
            t.html('consoleUsers.userTokenTable.revoke') + '</button></form>'
          : '') + '</td></tr>';
    };
    const appPasswordsBlock = '<h3>' +
      t.html('consoleUsers.mfaSection.appHeading') + '</h3>' +
      kit.note(kit.esc(doorsView.sentence)) +
      (held.unreadable
        ? kit.warn(t.html('consoleUsers.mfaSection.appUnreadable'))
        : (held.passwords.length
            ? '<table><tr><th>' + t.html('consoleUsers.mfaSection.thName') +
              '</th><th>' + t.html('consoleUsers.mfaSection.thId') +
              '</th><th>' + t.html('consoleUsers.mfaSection.thAcceptedAt') +
              '</th>' +
              '<th>' + t.html('consoleUsers.mfaSection.thMade') + '</th><th>' +
              t.html('consoleUsers.mfaSection.thLastUsed') +
              '</th><th></th></tr>' +
              held.passwords.map(appRow).join('') + '</table>'
            : kit.note(t.html('consoleUsers.mfaSection.appNone')))) +
      (state.write
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="create-app-password">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          '<input type="hidden" name="from" value="user">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<div class="formrow"><label' +
          kit.tip(t.text('consoleUsers.mfaSection.appNameTip')) + '>' +
          t.html('consoleUsers.mfaSection.thName') + ' <input type="text" ' +
          'name="name" maxlength="64" required></label></div>' +
          '<div class="formrow">' +
          // ONE NAME FOR THE COLUMN, a value per door (#446): the static
          // console sends this form as JSON, where a repeated name is the
          // operation's `doors` list. (The portal's server-read form keeps
          // `door_<door>` — a form parser there keeps the last of a name.)
          // The tooltips are common/app_passwords.ts's DOORS, said again
          // here because a renderer requires nothing but its own kind.
          [['ldap', t.text('consoleUsers.mfaSection.doorLdap')],
           ['wstrust', t.text('consoleUsers.mfaSection.doorWstrust')],
           ['scim', t.text('consoleUsers.mfaSection.doorScim')],
           ['ssf', t.text('consoleUsers.mfaSection.doorSsf')],
           ['est', t.text('consoleUsers.mfaSection.doorEst')]]
            .map(function (door) {
            return '<label' +
                   kit.tip(t.text('consoleUsers.mfaSection.acceptAt',
                                  { door: door[1] })) +
                   '><input type="checkbox" ' +
                   'name="doors" value="' + kit.esc(door[0]) + '"> ' +
                   kit.esc(door[0]) + '</label> ';
          }).join('') + '</div><div class="formrow"><button type="submit" ' +
          'title="' + kit.esc(t.text('consoleUsers.mfaSection.makeAppTitle')) +
          '">' + t.html('consoleUsers.mfaSection.makeApp') +
          '</button></div></form>' +
          kit.note(t.html('consoleUsers.mfaSection.shownOnce'))
        : kit.note(t.html('consoleUsers.mfaSection.appNeedsWrite')));

    // --- identity verifications (#127, 2026-09-23) ------------------------
    // WHAT A CLIENT'S `verified_claims` REQUEST IS ANSWERED FROM (OpenID
    // Connect for Identity Assurance 1.0). The list — framework, evidence,
    // the claims covered, where it came from — with a Remove per row, and a
    // form that records one: a single evidence element as flat fields, which
    // `identity_assurance.ts`'s `fromForm()` turns into the element the API
    // takes as JSON. With no script, every type's fields are drawn and those
    // of the types not chosen are ignored. `POST
    // /admin-api/users/record-verification` and `remove-verification` are
    // the same two acts (rule 7), and `GET /admin-api/users/verifications`
    // is this list, paged.
    const ida = data.verifications;
    const IDA_TIPS = idaTips(t);
    const option = function (value, label?) {
      return '<option value="' + kit.esc(value) + '">' +
             kit.esc(label || value) + '</option>';
    };
    const select = function (name, values, blank?, tip?) {
      return '<select name="' + name + '"' + kit.tip(tip || '') + '>' +
             (blank ? option('', blank) : '') +
             values.map(function (one) {
               return option(one);
             }).join('') + '</select>';
    };
    const field = function (label, name, placeholder?, tip?) {
      return '<label' + kit.tip(tip || '') + '>' + kit.esc(label) +
             ' <input type="text" name="' +
             name + '" maxlength="256"' + (placeholder
               ? ' placeholder="' + kit.esc(placeholder) + '"' : '') +
             '></label> ';
    };
    const idaRow = function (one) {
      const v = one.verification || {};
      return '<tr><td><code>' + kit.esc(v.trust_framework || '') +
        '</code>' + (v.assurance_level
          ? ' (' + kit.esc(v.assurance_level) + ')' : '') + '</td><td>' +
        kit.esc((v.evidence || []).map(function (e) {
          const detail = (e.document_details && e.document_details.type) ||
                         (e.record && e.record.type) ||
                         (e.attestation && e.attestation.type) ||
                         e.signature_type || '';
          return e.type + (detail ? ' — ' + detail : '');
        }).join('; ') || t.text('consoleUsers.mfaSection.noEvidence')) +
        '</td><td>' +
        kit.esc(Object.keys(one.claims || {}).join(', ')) + '</td><td>' +
        kit.esc(v.time ? kit.whenText(v.time) : '—') + '</td><td>' +
        kit.esc(one.source || '') + (one.by ? ' (' + kit.esc(one.by) +
                                      ')' : '') + '</td><td>' +
        (state.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="remove-verification">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="id" value="' + kit.esc(one.id) +
            '"><input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><button class="danger" type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.removeVerificationTip')) +
            '>' + t.html('consoleUsers.mfaSection.remove') + '</button></form>'
          : '') + '</td></tr>';
    };
    const verificationsBlock = '<h3>' +
      t.html('consoleUsers.mfaSection.idaHeading') + '</h3>' +
      kit.note(t.html('consoleUsers.mfaSection.idaNote') +
                (data.inventsClaimValues
                  ? t.html('consoleUsers.mfaSection.idaInvents')
                  : t.html('consoleUsers.mfaSection.idaNothing'))) +
      (ida.verifications.length
        ? '<table><tr><th>' + t.html('consoleUsers.mfaSection.thFramework') +
          '</th><th>' + t.html('consoleUsers.mfaSection.thEvidence') +
          '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.thClaims') + '</th><th>' +
          t.html('consoleUsers.mfaSection.thVerified') + '</th><th>' +
          t.html('consoleUsers.mfaSection.thSource') + '</th><th></th></tr>' +
          ida.verifications.map(idaRow).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.noneRecorded') +
                   '</strong>')) +
      (state.write && ida.trustFrameworks.length
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="record-verification">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          '<input type="hidden" name="from" value="user">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<div class="formrow"><label' + kit.tip(IDA_TIPS.framework) +
          '>' + t.html('consoleUsers.mfaSection.thFramework') + ' ' +
          select('trust_framework', ida.trustFrameworks) + '</label> ' +
          field(t.text('consoleUsers.mfaSection.assuranceLevel'),
                'assurance_level', '', IDA_TIPS.level) +
          field(t.text('consoleUsers.mfaSection.verifiedAt'), 'time',
                t.text('consoleUsers.mfaSection.timeHint'), IDA_TIPS.time) +
          '</div><div class="formrow"><label' + kit.tip(IDA_TIPS.evidence) +
          '>' + t.html('consoleUsers.mfaSection.thEvidence') + ' ' +
          select('evidence_type', ida.evidenceTypes,
                 t.text('consoleUsers.mfaSection.noEvidence')) + '</label> ' +
          '<label' + kit.tip(IDA_TIPS.check) + '>' +
          t.html('consoleUsers.mfaSection.checkMethod') + ' ' +
          select('check_method', ida.checkMethods,
                 t.text('consoleUsers.mfaSection.noEvidence')) +
          '</label></div>' +
          '<div class="formrow"><strong>document:</strong> <label' +
          kit.tip(IDA_TIPS.documentType) + '>' +
          t.html('consoleUsers.mfaSection.type') + ' ' +
          select('document_type', ida.documentTypes) + '</label> ' +
          field(t.text('consoleUsers.mfaSection.number'), 'document_number',
                '', IDA_TIPS.documentNumber) +
          field(t.text('consoleUsers.mfaSection.issuer'), 'issuer_name', '',
                IDA_TIPS.issuer) +
          field(t.text('consoleUsers.mfaSection.issuerCountry'),
                'issuer_country', 'DEU', IDA_TIPS.country) +
          field(t.text('consoleUsers.mfaSection.issued'), 'date_of_issuance',
                'YYYY-MM-DD', IDA_TIPS.issued) +
          field(t.text('consoleUsers.mfaSection.expires'), 'date_of_expiry',
                'YYYY-MM-DD', IDA_TIPS.expires) +
          '</div>' +
          '<div class="formrow"><strong>electronic_record:</strong> ' +
          '<label' + kit.tip(IDA_TIPS.recordType) + '>' +
          t.html('consoleUsers.mfaSection.type') + ' ' +
          select('record_type', ida.electronicRecordTypes) +
          '</label> ' + field(t.text('consoleUsers.mfaSection.thSource'),
                               'source_name', '',
                               IDA_TIPS.recordSource) + '</div>' +
          '<div class="formrow"><strong>vouch:</strong> <label' +
          kit.tip(IDA_TIPS.vouchType) + '>' +
          t.html('consoleUsers.mfaSection.type') + ' ' +
          select('attestation_type', ida.attestationTypes) + '</label> ' +
          field(t.text('consoleUsers.mfaSection.reference'),
                'reference_number', '', IDA_TIPS.reference) +
          field(t.text('consoleUsers.mfaSection.voucher'), 'voucher_name', '',
                IDA_TIPS.voucher) + '</div>' +
          '<div class="formrow"><strong>electronic_signature:</strong> ' +
          field(t.text('consoleUsers.mfaSection.signatureType'),
                'signature_type', '', IDA_TIPS.signatureType) +
          field(t.text('consoleUsers.mfaSection.issuer'), 'signature_issuer',
                '', IDA_TIPS.signatureIssuer) +
          field(t.text('consoleUsers.mfaSection.serialNumber'),
                'serial_number', '', IDA_TIPS.serial) +
          field(t.text('consoleUsers.mfaSection.created'), 'created_at',
                '2026-09-23T10:00:00Z', IDA_TIPS.created) + '</div>' +
          '<div class="formrow">' +
          t.html('consoleUsers.mfaSection.claimsVerified') + ' ' +
          ida.verifiableClaims.map(function (claim) {
            // One field per claim, as the app-password doors are: a form
            // body keeps only the last of a repeated name.
            return '<label' +
                   kit.tip(t.text('consoleUsers.mfaSection.recordClaimTip',
                                  { claim: claim })) +
                   '><input type="checkbox" name="claim_' +
                   kit.esc(claim) + '" value="on"> ' + kit.esc(claim) +
                   '</label> ';
          }).join('') + '</div><div class="formrow"><button ' +
          'type="submit" title="' +
          kit.esc(t.text('consoleUsers.mfaSection.recordTitle')) +
          '">' + t.html('consoleUsers.mfaSection.record') +
          '</button></div></form>'
        : (state.write
            ? kit.note(t.html('consoleUsers.mfaSection.noFrameworkBefore') +
                        '<a href="/admin/oauth2">OAuth 2.0 / OIDC</a>' +
                        t.html('consoleUsers.mfaSection.noFrameworkAfter'))
            : kit.note(t.html('consoleUsers.mfaSection.idaNeedsWrite'))));

    // --- devices (#130, 2026-09-23) ----------------------------------------
    // THE PERSON'S DEVICES: the entries in ou=devices they own, each linked
    // to the applications that used it, with whether its Native SSO secret
    // is live, and a Remove each. `GET /admin-api/users/devices` and `POST
    // /admin-api/users/remove-device` are the same (rule 7).
    const deviceView = data.devices;
    const deviceRow = function (one) {
      return '<tr><td><a href="/admin/devices?device=' +
        encodeURIComponent(one.id) + '">' + kit.esc(one.label) +
        '</a><br><code>' + kit.esc(one.id) + '</code></td><td>' +
        (one.applications.length
          ? one.applications.map(function (dn) {
              return '<code>' + kit.esc(dn) + '</code>';
            }).join('<br>') : '—') + '</td><td>' +
        (one.nativeSso
          ? (one.sessionLive ? t.html('consoleUsers.mfaSection.live')
                             : t.html('consoleUsers.mfaSection.sessionEnded'))
          : t.html('consoleUsers.secondFactorCell.none')) + '</td><td>' +
        kit.esc(one.lastUsed ? kit.whenText(one.lastUsed) : '—') +
        '</td><td>' +
        (state.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="remove-device">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="id" value="' + kit.esc(one.id) +
            '"><input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><button class="danger" type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.removeDeviceTip')) +
            '>' + t.html('consoleUsers.mfaSection.remove') + '</button></form>'
          : '') + '</td></tr>';
    };
    const devicesBlock = '<h3>' +
      t.html('consoleUsers.mfaSection.devicesHeading') + '</h3>' +
      kit.note(t.html('consoleUsers.mfaSection.devicesBefore') +
                '<a href="/admin/devices">' +
                t.html('consoleUsers.mfaSection.devicesLink') + '</a>.') +
      (deviceView.devices.length
        ? '<table><tr><th>' + t.html('consoleUsers.mfaSection.thDevice') +
          '</th><th>' + t.html('consoleUsers.mfaSection.thApplications') +
          '</th>' +
          '<th>Native SSO</th><th>' +
          t.html('consoleUsers.mfaSection.thLastUsed') +
          '</th><th></th></tr>' +
          deviceView.devices.map(deviceRow).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.none') +
                   '</strong>')) +
      (state.write ? ''
        : kit.note(t.html('consoleUsers.mfaSection.removeNeedsWrite')));

    // --- stored certificates (#1061, 2026-10-27) ----------------------------
    // THE CERTIFICATES STORED IN THE PERSON'S `userCertificate`: a
    // certificate from an outside certificate authority signs them in only
    // while it is stored here, byte for byte, and on no other entry. The
    // list with a Remove each, and a form that stores one. `GET
    // /admin-api/users/certificates`, `POST /admin-api/users/add-certificate`
    // and `remove-certificate` are the same three (rule 7).
    const certView = data.certificates && data.certificates.ok
      ? data.certificates : { certificates: [] };
    const certRow = function (one) {
      return '<tr><td><code>' + kit.esc(one.subject || '—') + '</code></td>' +
        '<td><code>' + kit.esc(one.issuer || '—') + '</code></td><td>' +
        kit.esc(one.notBefore || '—') + ' – ' + kit.esc(one.notAfter || '—') +
        (one.expired
          ? ' <strong>' + t.html('consoleUsers.mfaSection.certExpired') +
            '</strong>' : '') +
        '</td><td><code>' + kit.esc(one.sha256) + '</code></td><td>' +
        (state.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="remove-certificate">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="sha256" value="' +
            kit.esc(one.sha256) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><button class="danger" type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.certRemoveTip')) +
            '>' + t.html('consoleUsers.mfaSection.remove') + '</button></form>'
          : '') + '</td></tr>';
    };
    // EACH KIND OF CERTIFICATE ON KEY PAIRS IS A FRAME (.secframe), headed
    // inside it, and the form that adds one a frame inside that, as each
    // RFC 7523/7522 profile above them is drawn.
    const subFrame = function (heading, body) {
      return '<div class="secframe"><h4>' + heading + '</h4>' + body +
             '</div>';
    };
    // THE PERSON'S S/MIME AND SSH USER CERTIFICATES (#2050), on the entry
    // beside the stored ones and listed with them; neither signs anybody
    // in, so neither has a form here. The S/MIME certificate is the
    // person's to set on the portal; an SSH certificate is revoked on the
    // Hardware tokens page, and its register decides what the entry holds.
    const smimeRows = certView.smimeCertificates || [];
    const smimeFrame = subFrame(
      t.html('consoleUsers.mfaSection.smimeHeading'),
      kit.note(t.html('consoleUsers.mfaSection.smimeLead')) +
      (smimeRows.length
        ? '<table><tr><th>' +
          t.html('consoleUsers.mfaSection.certThSubject') + '</th><th>' +
          t.html('consoleUsers.mfaSection.certThIssuer') + '</th><th>' +
          t.html('consoleUsers.mfaSection.certThValidity') + '</th><th>' +
          'SHA-256</th></tr>' +
          smimeRows.map(function (one) {
            return '<tr><td><code>' + kit.esc(one.subject || '—') +
              '</code></td><td><code>' + kit.esc(one.issuer || '—') +
              '</code></td><td>' + kit.esc(one.notBefore || '—') + ' – ' +
              kit.esc(one.notAfter || '—') +
              (one.expired
                ? ' <strong>' +
                  t.html('consoleUsers.mfaSection.certExpired') +
                  '</strong>' : '') +
              '</td><td><code>' + kit.esc(one.sha256 || '—') +
              '</code></td></tr>';
          }).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.none') +
                   '</strong>')));
    const sshRows = certView.sshCertificates || [];
    const sshFrame = subFrame(
      t.html('consoleUsers.mfaSection.sshHeading'),
      kit.note(t.html('consoleUsers.mfaSection.sshLead')) +
      (sshRows.length
        ? '<table><tr><th>' +
          t.html('consoleUsers.mfaSection.sshThSerial') + '</th><th>' +
          t.html('consoleUsers.mfaSection.sshThKey') + '</th><th>' +
          t.html('consoleUsers.mfaSection.sshThPrincipals') + '</th><th>' +
          t.html('consoleUsers.mfaSection.sshThExpires') + '</th><th>' +
          t.html('consoleUsers.mfaSection.sshThAuthority') + '</th></tr>' +
          sshRows.map(function (one) {
            return '<tr><td><code>' + kit.esc(one.serialHex) +
              '</code></td><td><code>' + kit.esc(one.keyType) + ' ' +
              kit.esc(one.keyFingerprint) + '</code></td><td>' +
              kit.esc((one.principals || []).join(', ')) + '</td><td>' +
              kit.esc(one.notAfter || '—') + '</td><td>' +
              kit.esc(one.authority) + '</td></tr>';
          }).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.none') +
                   '</strong>')));
    const certificatesBlock = '<section class="secframe"><h2>' +
      t.html('consoleUsers.mfaSection.certificatesHeading') + '</h2>' +
      kit.note(t.html('consoleUsers.mfaSection.certificatesLead')) +
      (certView.certificates.length
        ? '<table><tr><th>' +
          t.html('consoleUsers.mfaSection.certThSubject') + '</th><th>' +
          t.html('consoleUsers.mfaSection.certThIssuer') + '</th><th>' +
          t.html('consoleUsers.mfaSection.certThValidity') + '</th><th>' +
          'SHA-256</th><th></th></tr>' +
          certView.certificates.map(certRow).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.none') +
                   '</strong>')) +
      (state.write
        ? subFrame(t.html('consoleUsers.mfaSection.certAddHeading'),
          '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="add-certificate">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          '<input type="hidden" name="from" value="user">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<div class="formrow"><label' +
          kit.tip(t.text('consoleUsers.mfaSection.certAddTip')) + '>' +
          t.html('consoleUsers.mfaSection.certAddLabel') + '<br>' +
          '<textarea name="certificate" rows="6" cols="66" ' +
          'spellcheck="false"></textarea></label></div>' +
          '<div class="formrow"><button type="submit" title="' +
          kit.esc(t.text('consoleUsers.mfaSection.certAddTitle')) + '">' +
          t.html('consoleUsers.mfaSection.certAdd') +
          '</button></div></form>')
        : kit.note(t.html('consoleUsers.mfaSection.certNeedsWrite'))) +
      smimeFrame + sshFrame +
      '</section>';

    // --- message-signing certificates (#521, 2026-10-28) ---------------------
    // WHAT THE PERSON SIGNS A WS-TRUST REQUEST WITH, issued by an
    // administrator — rcbj's decision on #521; the person has no door to one
    // on the user portal. The list with a Revoke each, and a form that issues
    // one; the issue answers with a page of downloads, the only copy of the
    // key (`WebAnswers.signingCertificate()`). `POST /admin-api/users/
    // issue-signing-certificate` and `revoke-signing-certificate` are the
    // same two (rule 7), and `mfa.signing` of the person's
    // `GET /admin-api/users` answer is this list. No script: plain forms.
    const signView = data.signing && data.signing.ok
      ? data.signing
      : { certificates: [], active: 0, max: 0, keyAlgorithms: [],
          revocationReasons: [], passwordMin: 8, caAvailable: false,
          implicitName: '' };
    const signRow = function (one) {
      return '<tr><td><code>' + kit.esc(one.subject || '—') + '</code>' +
        '<div class="sub">' +
        (one.label ? kit.esc(one.label) + ' &middot; ' : '') +
        t.html('consoleUsers.mfaSection.signingSerial') + ' <code>' +
        kit.esc(one.serialHex) + '</code> &middot; ' + kit.esc(one.keyAlg) +
        ' &middot; ' + t.html('consoleUsers.mfaSection.signingUntil') +
        ' <code>' + kit.esc(one.notAfter) + '</code></div></td><td>' +
        '<span class="state-' + (one.state === 'valid' ? 'valid' : 'revoked') +
        '">' + kit.esc(one.state) + '</span>' + (one.reason
          ? '<div class="sub">' + kit.esc(one.reason) + '</div>' : '') +
        '</td><td>' +
        (state.write && one.state === 'valid'
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="revoke-signing-certificate">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="serialHex" value="' +
            kit.esc(one.serialHex) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><select name="reason" aria-label="' +
            kit.esc(t.text('consoleUsers.mfaSection.signingReason')) + '">' +
            signView.revocationReasons.map(function (reason) {
              return '<option value="' + kit.esc(reason) + '">' +
                     kit.esc(reason) + '</option>';
            }).join('') + '</select> <button class="danger" type="submit">' +
            t.html('consoleUsers.mfaSection.signingRevoke') +
            '</button></form>'
          : '') + '</td></tr>';
    };
    const signIssue = !state.write
      ? kit.note(t.html('consoleUsers.mfaSection.signingNeedsWrite'))
      : (!signView.caAvailable
        ? kit.note(t.html('consoleUsers.mfaSection.signingNoCa') +
                   ' <a href="/admin/pki">/admin/pki</a>.')
        : (signView.active >= signView.max
          ? kit.note(t.html('consoleUsers.mfaSection.signingAtMax',
                            { n: signView.active }))
          : subFrame(t.html('consoleUsers.mfaSection.signingIssueHeading'),
            '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="issue-signing-certificate">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '">' +
            '<div class="formrow"><label for="signing-label">' +
            t.html('consoleUsers.mfaSection.signingLabel') + '</label>' +
            '<input id="signing-label" name="label" maxlength="40" ' +
            'placeholder="' +
            kit.esc(t.text('consoleUsers.mfaSection.signingPlaceholder')) +
            '"><label for="signing-alg">' +
            t.html('consoleUsers.mfaSection.signingKey') + '</label>' +
            '<select id="signing-alg" name="keyAlg">' +
            signView.keyAlgorithms.map(function (alg) {
              return '<option value="' + kit.esc(alg) + '"' +
                     (alg === signView.defaultKeyAlg ? ' selected' : '') +
                     '>' + kit.esc(alg) + '</option>';
            }).join('') + '</select></div>' +
            '<div class="formrow"><label for="signing-password">' +
            t.html('consoleUsers.mfaSection.signingPassword') +
            '</label><input type="password" id="signing-password" ' +
            'name="password" minlength="' + signView.passwordMin +
            '" required autocomplete="new-password"><label ' +
            'for="signing-confirm">' +
            t.html('consoleUsers.mfaSection.signingAgain') + '</label>' +
            '<input type="password" id="signing-confirm" name="confirm" ' +
            'minlength="' + signView.passwordMin + '" required ' +
            'autocomplete="new-password"></div>' +
            '<div class="formrow"><button type="submit">' +
            t.html('consoleUsers.mfaSection.signingIssue') +
            '</button><span class="sub">' +
            t.html('consoleUsers.mfaSection.signingOnce') +
            '</span></div></form>')));
    const signingBlock = '<section class="secframe"><h2>' +
      t.html('consoleUsers.mfaSection.signingHeading') + '</h2>' +
      kit.note(t.html('consoleUsers.mfaSection.signingLead',
                      { name: signView.implicitName })) +
      (signView.certificates.length
        ? '<table><tr><th>' +
          t.html('consoleUsers.mfaSection.signingThCertificate') +
          '</th><th>' + t.html('consoleUsers.mfaSection.signingThState') +
          '</th><th></th></tr>' +
          signView.certificates.map(signRow).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.none') +
                   '</strong>')) +
      signIssue + '</section>';

    // --- TLS client certificates, issued here from this realm's CA --------
    // THE KEY PAIR A CLIENT PRESENTS AT A HANDSHAKE, generated on this
    // page (or by the same action on /admin-api) and mapped to the person
    // by the register. The subject is the directory entry's. A certificate
    // stored from an outside authority is the section above this one, and
    // is a different credential.
    const tlsView = data.tls && data.tls.ok
      ? data.tls
      : { certificates: [], active: 0, max: 0, keyAlgorithms: [],
          revocationReasons: [], passwordMin: 8, caAvailable: false,
          implicitName: '', subjectDn: '', entryDn: '' };
    const tlsRow = function (one) {
      return '<tr><td><code>' + kit.esc(one.subject || '—') + '</code>' +
        '<div class="sub">' +
        (one.label ? kit.esc(one.label) + ' &middot; ' : '') +
        t.html('consoleUsers.mfaSection.signingSerial') + ' <code>' +
        kit.esc(one.serialHex) + '</code> &middot; ' + kit.esc(one.keyAlg) +
        ' &middot; ' + t.html('consoleUsers.mfaSection.signingUntil') +
        ' <code>' + kit.esc(one.notAfter) + '</code></div></td><td>' +
        '<span class="state-' + (one.state === 'valid' ? 'valid' : 'revoked') +
        '">' + kit.esc(one.state) + '</span>' + (one.reason
          ? '<div class="sub">' + kit.esc(one.reason) + '</div>' : '') +
        '</td><td>' +
        (state.write && one.state === 'valid'
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="revoke-tls-client-certificate">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="serialHex" value="' +
            kit.esc(one.serialHex) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><select name="reason" aria-label="' +
            kit.esc(t.text('consoleUsers.mfaSection.signingReason')) + '">' +
            tlsView.revocationReasons.map(function (reason) {
              return '<option value="' + kit.esc(reason) + '">' +
                     kit.esc(reason) + '</option>';
            }).join('') + '</select> <button class="danger" type="submit">' +
            t.html('consoleUsers.mfaSection.signingRevoke') +
            '</button></form>'
          : '') + '</td></tr>';
    };
    const tlsIssue = !state.write
      ? kit.note(t.html('consoleUsers.mfaSection.tlsNeedsWrite'))
      : (!tlsView.caAvailable
        ? kit.note(t.html('consoleUsers.mfaSection.tlsNoCa') +
                   ' <a href="/admin/pki">/admin/pki</a>.')
        : (tlsView.active >= tlsView.max
          ? kit.note(t.html('consoleUsers.mfaSection.tlsAtMax',
                            { n: tlsView.active }))
          : subFrame(t.html('consoleUsers.mfaSection.tlsIssueHeading'),
            '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="issue-tls-client-certificate">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '">' +
            '<div class="formrow"><label for="tls-label">' +
            t.html('consoleUsers.mfaSection.signingLabel') + '</label>' +
            '<input id="tls-label" name="label" maxlength="40" ' +
            'placeholder="' +
            kit.esc(t.text('consoleUsers.mfaSection.signingPlaceholder')) +
            '"><label for="tls-alg">' +
            t.html('consoleUsers.mfaSection.signingKey') + '</label>' +
            '<select id="tls-alg" name="keyAlg">' +
            tlsView.keyAlgorithms.map(function (alg) {
              return '<option value="' + kit.esc(alg) + '"' +
                     (alg === tlsView.defaultKeyAlg ? ' selected' : '') +
                     '>' + kit.esc(alg) + '</option>';
            }).join('') + '</select></div>' +
            '<div class="formrow"><label for="tls-password">' +
            t.html('consoleUsers.mfaSection.signingPassword') +
            '</label><input type="password" id="tls-password" ' +
            'name="password" minlength="' + tlsView.passwordMin +
            '" required autocomplete="new-password"><label ' +
            'for="tls-confirm">' +
            t.html('consoleUsers.mfaSection.signingAgain') + '</label>' +
            '<input type="password" id="tls-confirm" name="confirm" ' +
            'minlength="' + tlsView.passwordMin + '" required ' +
            'autocomplete="new-password"></div>' +
            '<div class="formrow"><button type="submit">' +
            t.html('consoleUsers.mfaSection.tlsIssue') +
            '</button><span class="sub">' +
            t.html('consoleUsers.mfaSection.signingOnce') +
            '</span></div></form>')));
    const tlsBlock = '<section class="secframe"><h2>' +
      t.html('consoleUsers.mfaSection.tlsHeading') + '</h2>' +
      kit.note(t.html('consoleUsers.mfaSection.tlsLead',
                      { name: tlsView.implicitName })) +
      (tlsView.subjectDn
        ? kit.note(t.html('consoleUsers.mfaSection.tlsSubject') +
                   ' <code>' + kit.esc(tlsView.subjectDn) + '</code>')
        : '') +
      (tlsView.entryDn
        ? kit.note(t.html('consoleUsers.mfaSection.tlsEntry') +
                   ' <code>' + kit.esc(tlsView.entryDn) + '</code>')
        : '') +
      (tlsView.certificates.length
        ? '<table><tr><th>' +
          t.html('consoleUsers.mfaSection.signingThCertificate') +
          '</th><th>' + t.html('consoleUsers.mfaSection.signingThState') +
          '</th><th></th></tr>' +
          tlsView.certificates.map(tlsRow).join('') + '</table>'
        : kit.note('<strong>' + t.html('consoleUsers.mfaSection.none') +
                   '</strong>')) +
      tlsIssue + '</section>';

    // --- self-issued IDs (#129, 2026-09-23) --------------------------------
    // THE WALLET KEYS WHOSE SIOPv2 ID TOKEN SIGNS THIS PERSON IN. The list
    // with a Remove each, and a form that enrols one BY VALUE — the
    // administrator's door; the person's own proves the key on
    // `/portal/self-issued`. `POST /admin-api/users/enrol-self-issued-subject`
    // and `remove-self-issued-subject` are the same two acts (rule 7), as is
    // `set-preferred-self-issued-subject` for the preferred DID (#693), and
    // `GET /admin-api/users/self-issued-subjects` is this list.
    const siopView = data.selfIssued;
    const siopRow = function (one) {
      return '<tr><td><code>' + kit.esc(one.subject) + '</code></td><td>' +
        kit.esc(one.label || '') + '</td><td>' +
        kit.esc(one.enrolledAt ? kit.whenText(one.enrolledAt) : '—') +
        (one.by ? t.html('consoleUsers.mfaSection.by', { who: one.by }) : '') +
        // HOW IT WAS ENROLLED (#693): proved by the person's wallet, or by
        // value from this console or the API, unproven.
        // A DID this realm published for them with a key it keeps, or
        // handed over and not yet proved (#1291).
        '</td><td>' + (one.proof === 'wallet'
          ? t.html('consoleUsers.mfaSection.siopProofWallet')
          : one.proof === 'realm'
            ? t.html('consoleUsers.mfaSection.siopProofRealm')
            : one.proof === 'issued'
              ? t.html('consoleUsers.mfaSection.siopProofIssued')
              : t.html('consoleUsers.mfaSection.siopProofAdmin')) +
        // WHERE THE KEY CAME FROM (2026-10-20), as the portal shows it:
        // one short line, the whole of it on hover.
        '</td><td>' + UsersPage.siopLocationCell(one.location, t) +
        // THE PREFERRED DID (#693): the mark, and a button that sets it on
        // a proved DID or clears it — `set-preferred-self-issued-subject`.
        '</td><td>' + (one.preferred
          ? '<strong>' + t.html('consoleUsers.mfaSection.siopIsPreferred') +
            '</strong> ' : '') +
        (state.write && (one.preferred ||
                         ((one.proof === 'wallet' || one.proof === 'realm' ||
                           one.proof === 'issued') &&
                          /^did:/.test(String(one.subject))))
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="set-preferred-self-issued-subject">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="subject" value="' +
            (one.preferred ? '' : kit.esc(one.subject)) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) +
            '"><button type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.siopPreferTip')) + '>' +
            (one.preferred ? t.html('consoleUsers.mfaSection.siopUnprefer')
                           : t.html('consoleUsers.mfaSection.siopPrefer')) +
            '</button></form>'
          : '') +
        '</td><td>' +
        (state.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="remove-self-issued-subject">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="subject" value="' +
            kit.esc(one.subject) + '"><input type="hidden" name="from" ' +
            'value="user"><input type="hidden" name="back" value="' +
            kit.esc(back) + '"><button class="danger" ' +
            'type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.removeSiopTip')) +
            '>' + t.html('consoleUsers.mfaSection.remove') + '</button></form>'
          : '') + '</td></tr>';
    };
    // Framed as Key pairs frames each profile (`secframe`, rcbj 2026-11-16,
    // #1844): the list, its note and the enrol form read as one block.
    const selfIssuedBlock = '<section class="secframe"><h3>' +
      t.html('consoleUsers.mfaSection.siopHeading') + '</h3>' +
      kit.note(t.html('consoleUsers.mfaSection.siopNote',
                      { on: siopView.signInEnabled ? 'yes' : 'no' })) +
      (siopView.subjects.length
        ? '<table><tr><th>' + t.html('consoleUsers.mfaSection.thSubject') +
          '</th><th>' + t.html('consoleUsers.mfaSection.thLabel') +
          '</th><th>' + t.html('consoleUsers.mfaSection.enrolled') + '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.siopThProof') + '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.siopThLocation') +
          '</th>' +
          '<th>' + t.html('consoleUsers.mfaSection.siopThPreferred') +
          '</th><th></th></tr>' + siopView.subjects.map(siopRow).join('') +
          '</table>'
        : kit.note(t.html('consoleUsers.mfaSection.siopNone'))) +
      (state.write
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" ' +
          'value="enrol-self-issued-subject">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          '<input type="hidden" name="from" value="user">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<div class="formrow"><label' +
          kit.tip(t.text('consoleUsers.mfaSection.siopSubjectTip')) + '>' +
          t.html('consoleUsers.mfaSection.thSubject') + ' <input ' +
          'type="text" name="subject" size="60" maxlength="2048" required ' +
          'placeholder="' +
          kit.esc(t.text('consoleUsers.mfaSection.siopSubjectHint')) +
          '"></label> <label' +
          kit.tip(t.text('consoleUsers.mfaSection.siopLabelTip')) + '>' +
          t.html('consoleUsers.mfaSection.thLabel') + ' ' +
          '<input type="text" name="label" maxlength="64"></label></div>' +
          '<div class="formrow"><button type="submit" title="' +
          kit.esc(t.text('consoleUsers.mfaSection.enrolTitle')) + '">' +
          t.html('consoleUsers.mfaSection.enrol') + '</button>' +
          '</div></form>'
        : kit.note(t.html('consoleUsers.mfaSection.siopNeedsWrite'))) +
      '</section>';

    // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the pane is one
    // frame, and each kind of second factor a frame inside it.
    const html = kit.frame(heading +
      kit.note(t.html('consoleUsers.mfaSection.leadBefore',
                      { name: row.name }) +
      '<a href="/admin/totp">TOTP MFA</a>' +
      t.html('consoleUsers.mfaSection.leadAnd') +
      '<a href="/admin/webauthn">WebAuthn</a>' +
      t.html('consoleUsers.mfaSection.leadAfter')) +
      wayIn + [totpBlock, UsersPage.emailFactorBlock(t, key, mech, state,
                                                     carryBack, data.mail),
               keysBlock, recoveryBlock, appPasswordsBlock, devicesBlock,
               verificationsBlock].map(kit.frame).join(''));

    // ONE SOURCE for what this panel says (2026-09-12): the layer builds it,
    // this draws it — and since #446 draws it from the answer's `page.mfa`.
    // Stored certificates, message-signing and TLS client certificates are
    // drawn on Key pairs. Self-issued IDs and published DIDs are their own
    // Credentials sub-tab.
    return {
      factors: html,
      hotp: hotpBlock,
      yubi: yubiBlock,
      keyCertificates: certificatesBlock + signingBlock + tlsBlock,
      selfIssued: selfIssuedBlock + kit.frame(UsersPage.publishedDidsBlock(
        t, key, state, back, data.publishedDids))
    };
  }

  // A PERSON'S TOKENS AND KEYS (#2052, rcbj 2026-11-23: "I also want it to
  // be a tab on individual user objects. Reuse the code for these pages.").
  // Six Credentials sub-tabs, each drawn by its central Directory page's
  // own functions with the person fixed — `web_hardware_tokens.ts` and
  // `web_openpgp.ts` — from the answers the drill composes
  // (`web_pages.ts`: `personTokens`, `personOath`, `personYubi` since
  // #2071, `personOpenpgp`). Every
  // form posts to the central page's path and so reaches the same
  // `/admin-api` operation (rule 7); the runtime returns to the sub-tab it
  // was sent from. The one-time code token and the YubiKey OTP blocks, with
  // their Clear, moved here from Second factors. The names and order are
  // the portal's too (#2053).
  /**
   * The person's token and key sub-tabs of Credentials.
   *
   * @param ctx - the render context
   * @param t - the page's translator
   * @param key - the person
   * @param json - the drill's answer, with the composed members
   * @param mfaParts - `mfaSection()`'s pieces (`hotp`, `yubi`)
   * @returns the sub-tab panels
   */
  static tokenSubTabs(ctx, t, key, json, mfaParts) {
    const c = ctx;
    const tokens = json.personTokens || null;
    return [
      { id: 'ucred-hardware-tokens',
        label: t.text('console.nav.hardware-tokens'),
        html: HardwareTokensPage.personTokens(ctx.t, tokens, c, key) },
      { id: 'ucred-oath-tokens', label: t.text('console.nav.oath-tokens'),
        html: HardwareTokensPage.personOath(ctx.t, json.personOath || null,
                                            c, key, mfaParts.hotp || '') },
      { id: 'ucred-yubiotp', label: t.text('console.nav.yubiotp'),
        html: HardwareTokensPage.personYubi(ctx.t, json.personYubi || null,
                                            c, key, mfaParts.yubi || '') },
      { id: 'ucred-piv', label: t.text('console.nav.piv'),
        html: HardwareTokensPage.personPiv(ctx.t, tokens, c, key) },
      // THE CERTIFICATE SIGN-IN BINDINGS (#2080): `stsCertificateBinding`,
      // the values a realm's certificate sign-in profiles find this person
      // by, derived from their certificate and written through
      // users/add-attribute (`web_cert_sign_in.ts`).
      { id: 'ucred-cert-binding',
        label: t.text('consoleCertSignIn.person.tab'),
        html: CertSignInEditors.personBindings(ctx.t, key,
          UsersPage.attributeValues(json.attributeEditor,
                                    'stsCertificateBinding'),
          !!ctx.write) },
      { id: 'ucred-ssh', label: t.text('console.nav.ssh-user-ca'),
        html: HardwareTokensPage.personSsh(ctx.t, tokens, c, key) },
      { id: 'ucred-openpgp',
        label: t.text('consoleUsers.detail.tabOpenpgp'),
        html: OpenPgpPage.personPanel(ctx.t, json.personOpenpgp || null,
                                      !!ctx.write) }
    ];
  }

  /**
   * The values a person's entry holds of one attribute, from the answer's
   * attribute editor.
   *
   * @param editor - `attributeEditor`, or null with no entry
   * @param name - the attribute
   * @returns the values, as text
   */
  static attributeValues(editor, name: string): string[] {
    const row = editor && Array.isArray(editor.attributes)
      ? editor.attributes.filter(function (one) {
        return one.name === name;
      })[0] : null;
    return row && Array.isArray(row.values) ? row.values.map(String) : [];
  }

  // The drill-down. Returns null when the identity is not one this service
  // knows, which the route below turns into an honest empty page rather than a
  // 404: a user can genuinely be forgotten to the cap between the click and the
  // page.
  // ===========================================================================
  // ONE PERSON'S SECOND FACTORS, ON THEIR OWN ROW (2026-09-10).
  //
  // **THIS IS WHERE `/admin/mfa`'s PER-PERSON HALF WENT.** That page listed
  // everybody and gave each row a Clear button; the roster is columns on the
  // list above now and this is the detail. What it buys is the thing a page of
  // forty people could not have: this section can say what the enrolment IS —
  // which digest, how many digits, how long a step, when it was set up, when it
  // was last used, whether the secret is sealed — and it can list a person's
  // passkeys one at a time.
  //
  // ---------------------------------------------------------------------------
  // TWO MECHANISMS, AND THE WEBAUTHN HALF IS THE ONE THAT NEEDS EXPLAINING.
  //
  // A PASSKEY HAS NO ROLE SINCE #1135. Until then each key was enrolled
  // `primary` (a way IN) or `mfa` (a second factor), and this section listed
  // them apart. Every key is listed together now, and whether a key may sign
  // somebody in on its own or answer the second step is the realm's
  // `webauthn.primaryAllowed` / `webauthn.mfaAllowed` and authentication
  // policy, asked at each sign-in (`webauthnPolicy.useAllowed()`) — the
  // section says which, and does not decide.
  //
  // ---------------------------------------------------------------------------
  // THE TWO REMOVALS ARE NOT THE SAME ACT AND THE BUTTONS SAY SO.
  //
  // Clearing an authenticator app CANNOT lock anybody out: a one-time code is
  // never a primary credential here, so clearing one drops the account to one
  // factor and never to none. Removing a security KEY can — it may be the only
  // credential there is — so it goes through `credentials.removeKey()`, which
  // refuses to remove the last way in. An operator must not be able to do what
  // the person themselves is stopped from doing.
  // ===========================================================================
  // ---------------------------------------------------------------------------
  // THE DIDs THIS REALM PUBLISHES FOR THE PERSON (#1291): each one's DID, a
  // link to its document, who holds its key, its version and state, and —
  // for Admin Write — Deactivate, which is `deactivate-published-did`
  // (rule 7). An administrator never creates or changes one: that is the
  // person's act on /portal/self-issued. `GET /admin-api/users/
  // published-dids` is this list.
  // ---------------------------------------------------------------------------
  /**
   * The Published DIDs block of a person's page.
   *
   * @param t - the translator
   * @param key - the person
   * @param state - the page's state (`write`)
   * @param back - where a form returns to
   * @param view - `GET /admin-api/users/published-dids`'s answer
   * @returns the HTML, or '' where the realm publishes none and they hold
   *   none
   */
  static publishedDidsBlock(t, key, state, back, view) {
    const dids = (view && view.dids) || [];
    if (!view || (!view.publishing && !dids.length)) {
      return '';
    }
    const row = function (one) {
      const custody = one.custody === 'realm'
        ? t.html('consoleUsers.mfaSection.pubCustodyRealm')
        : one.custody === 'download'
          ? t.html('consoleUsers.mfaSection.pubCustodyDownload')
          : t.html('consoleUsers.mfaSection.pubCustodyWallet');
      const stateText = one.state === 'active'
        ? t.html('consoleUsers.mfaSection.pubStateActive')
        : one.state === 'suspended'
          ? t.html('consoleUsers.mfaSection.pubStateSuspended')
          : t.html('consoleUsers.mfaSection.pubStateDeactivated');
      return '<tr><td><code>' + kit.esc(one.did) + '</code><br><a href="' +
        kit.esc(one.documentUrl) + '" target="_blank" rel="noopener ' +
        'noreferrer">' + t.html('consoleUsers.mfaSection.pubDocument') +
        '</a></td><td>' + custody + '</td><td>' +
        kit.esc(String(one.currentVersion)) + '</td><td>' +
        kit.esc(one.createdAt ? kit.whenText(one.createdAt) : '—') +
        '</td><td>' + stateText + '</td><td>' +
        (state.write && one.state !== 'deactivated'
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" ' +
            'value="deactivate-published-did">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) +
            '"><input type="hidden" name="did" value="' +
            kit.esc(one.did) + '"><input type="hidden" name="from" ' +
            'value="user"><input type="hidden" name="back" value="' +
            kit.esc(back) + '"><button class="danger" type="submit"' +
            kit.tip(t.text('consoleUsers.mfaSection.pubDeactivateTip')) +
            '>' + t.html('consoleUsers.mfaSection.pubDeactivate') +
            '</button></form>'
          : '') + '</td></tr>';
    };
    return '<h3>' + t.html('consoleUsers.mfaSection.pubHeading') + '</h3>' +
      kit.note(t.html('consoleUsers.mfaSection.pubNote')) +
      (dids.length
        ? '<table><tr><th>' + t.html('consoleUsers.mfaSection.pubThDid') +
          '</th><th>' + t.html('consoleUsers.mfaSection.pubThCustody') +
          '</th><th>' + t.html('consoleUsers.mfaSection.pubThVersion') +
          '</th><th>' + t.html('consoleUsers.mfaSection.pubThCreated') +
          '</th><th>' + t.html('consoleUsers.mfaSection.pubThState') +
          '</th><th></th></tr>' + dids.map(row).join('') + '</table>'
        : kit.note(t.html('consoleUsers.mfaSection.pubNone'))) +
      (state.write ? ''
        : kit.note(t.html('consoleUsers.mfaSection.pubNeedsWrite')));
  }

  // WHERE A SELF-ISSUED KEY CAME FROM (2026-10-20), the portal's column on
  // this page too (rule 7's list is the same rows): one short line — a web
  // wallet's host, an app's reported name, a short label — and the whole of
  // it in the `title`. The app's name is what a wallet said about itself,
  // so everything is escaped; the title is escaped here rather than through
  // `kit.tip()`, which reads its text as markup.
  /**
   * Draws one self-issued row's Location cell: a short line, the rest on
   * hover.
   *
   * @param location - the row's `location` (`{ kind, value }`), or absent
   * @param t - the page's translator
   * @returns the cell's HTML
   */
  static siopLocationCell(location, t) {
    const kind = location && location.kind ? String(location.kind) : '';
    const value = location && location.value ? String(location.value) : '';
    const key = 'consoleUsers.mfaSection.siopLocation';
    let shown = '';
    let tip = '';
    switch (kind) {
      case 'web': {
        let host = '';
        try {
          host = new URL(value).host;
        } catch {
          // Not an address: the short label stands in, the tooltip still has
          // what was stored.
          host = '';
        }
        shown = host || t.text(key + 'Web');
        tip = t.text(key + 'WebTip', { url: value });
        break;
      }
      case 'app':
        shown = value || t.text(key + 'AppUnnamed');
        tip = value ? t.text(key + 'AppTip', { name: value })
                    : t.text(key + 'AppUnnamedTip');
        break;
      case 'dc_api':
        shown = t.text(key + 'DcApi');
        tip = value ? t.text(key + 'DcApiOriginTip', { origin: value })
                    : t.text(key + 'DcApiTip');
        break;
      case 'admin':
        shown = t.text(key + 'Admin');
        tip = t.text(key + 'AdminTip');
        break;
      default:
        shown = t.text(key + 'None');
        tip = t.text(key + 'NoneTip');
        break;
    }
    return '<span class="oneline" title="' + kit.esc(tip) + '">' +
      kit.esc(shown) + '</span>';
  }

  // THE EMAILED SECOND FACTOR (#64) on a person's page: whether they opted
  // in, whether it is being used and why not, and the one control an operator
  // has over it — clearing it. There is no Turn On: the opt-in is the
  // person's (D8), and an operator who wanted them asked for a second factor
  // requires one, which the sign-in screen then asks them to set up.
  //
  // Beside it, the ADDRESS (#64 P2): what `mail` holds, whether it is
  // verified and by whom, and — for Admin Write — a form to set it, which
  // marks it verified because an administrator is a trusted source.
  /**
   * Draws a person's email address and emailed second factor, with the
   * Admin Write forms to turn the factor off, set an `aud_sub` and set the
   * address.
   *
   * An address set here is marked verified.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param mech - the person's mechanisms from credentials.mechanismsFor()
   * @param state - the gate state; `write` draws the forms
   * @param carryBack - hidden inputs carrying the way back
   * @param mail - `status` (`mailFactor.status()`), `usable` (whether the
   *   realm can send mail) and `audSubs` (`credentials.audSubsOf()`)
   * @returns the block as HTML
   */
  static emailFactorBlock(t, key, mech, state, carryBack, mail) {
    const mf = mech.mailFactor || { held: '', optedIn: '', why: '' };
    const status = mail.status;
    const mailUsable = mail.usable;
    const out = '<h3>' + t.html('consoleUsers.emailFactorBlock.heading') +
      '</h3>' +
      '<table class="key"><tr><th>' +
      t.html('consoleUsers.mfaSection.thWhat') + '</th><th>' +
      t.html('consoleUsers.mfaSection.thAnswer') + '</th></tr>' +
      '<tr><th>' + t.html('consoleUsers.emailFactorBlock.address') +
      '</th><td>' + (status.address
        ? '<code>' + kit.esc(status.address) + '</code> — ' +
          (status.verified
            ? '<span class="state-valid">' +
              t.html('consoleUsers.emailFactorBlock.verified') + '</span>'
            : '<span class="state-none">' +
              t.html('consoleUsers.emailFactorBlock.notVerified') + '</span>')
        : '<span class="state-none">' +
          t.html('consoleUsers.secondFactorCell.none') + '</span>') +
      '</td></tr>' +
      '<tr><th>' + t.html('consoleUsers.emailFactorBlock.factor') +
      '</th><td>' + (mf.optedIn
        ? (mf.held
          ? '<span class="state-valid">' +
            t.html('consoleUsers.emailFactorBlock.on') + '</span>' +
            t.html('consoleUsers.emailFactorBlock.onNote', { held: mf.held })
          : t.html('consoleUsers.emailFactorBlock.chosen',
                   { opted: mf.optedIn, why: mf.why }))
        : '<span class="state-none">' +
          t.html('consoleUsers.emailFactorBlock.off') + '</span>' +
          t.html('consoleUsers.emailFactorBlock.offBefore') +
          '<a href="/admin/policies#authn">' +
          t.html('consoleUsers.emailFactorBlock.authnPolicy') + '</a>' +
          t.html('consoleUsers.emailFactorBlock.offAfter')) + '</td></tr>' +
      (status.failures
        ? '<tr><th>' + t.html('consoleUsers.emailFactorBlock.failures') +
          '</th><td>' +
          kit.esc(String(status.failures)) + '</td></tr>' : '') +
      '</table>' +
      (state.write && mf.optedIn
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="clear-email-factor">' +
          UsersPage.evidenceField(t) +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          carryBack + '<div class="formrow"><button class="danger"' +
          kit.tip(t.text('consoleUsers.emailFactorBlock.turnOffTip')) + '>' +
          t.html('consoleUsers.emailFactorBlock.turnOff') +
          '</button></div></form>'
        : '') +
      // THE ACCOUNT IDS CLIENTS KNOW THIS PERSON BY (#148): each sent as the
      // ID Token's `aud_sub` to that client (Enterprise Extensions 2.3).
      (state.write
        ? '<div id="aud-sub"><p class="sub">' +
          t.html('consoleUsers.emailFactorBlock.accountIds') + ' ' +
          (mail.audSubs.map(
            (v: string) => '<code>' + kit.esc(v) + '</code>').join(', ') ||
            t.html('consoleUsers.secondFactorCell.none')) +
          '</p><form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="set-aud-sub">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          carryBack + '<div class="formrow"><label' +
          kit.tip(t.text('consoleUsers.emailFactorBlock.clientTip')) +
          '>client_id <input ' +
          'type="text" name="client" size="24" maxlength="256" required>' +
          '</label> <label' +
          kit.tip(t.text('consoleUsers.emailFactorBlock.audSubTip')) +
          '>aud_sub <input type="text" ' +
          'name="value" size="24" maxlength="255"></label> <button ' +
          'type="submit"' +
          kit.tip(t.text('consoleUsers.emailFactorBlock.setTip')) + '>' +
          t.html('consoleUsers.emailFactorBlock.set') +
          '</button></div></form></div>'
        : '') +
      (state.write
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="set-mail">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          carryBack + '<div class="formrow"><label' +
          kit.tip(t.text('consoleUsers.emailFactorBlock.addressTip')) + '>' +
          t.html('consoleUsers.emailFactorBlock.address') + ' <input ' +
          'type="email" name="mail" size="40" maxlength="254" required ' +
          'value="' + kit.esc(status.address) + '"></label> ' +
          '<button type="submit"' +
          kit.tip(t.text('consoleUsers.emailFactorBlock.setAddressTip')) +
          '>' + t.html('consoleUsers.emailFactorBlock.setAddress') +
          '</button></div></form>' +
          kit.note(t.html('consoleUsers.emailFactorBlock.setNote',
                          { usable: mailUsable ? 'yes' : 'no' }))
        : kit.note(t.html('consoleUsers.emailFactorBlock.needsWrite')));
    return out;
  }

  // A STORED KEY'S SIGNATURE ALGORITHM (2026-10-01), `credentials.
  // keyAlgorithm()`'s answer: the JOSE name and COSE identifier, marked
  // post-quantum (ML-DSA) or insecure (RS1). The answer carries it on each
  // key as `algorithm` since #446, and this draws it.
  /**
   * Draws a key's algorithm, marked post-quantum or insecure.
   *
   * @param t - the page's translator
   * @param algorithm - what `credentials.keyAlgorithm()` answered
   * @returns the cell's HTML
   */
  static algorithmCell(t, algorithm) {
    return '<code>' + kit.esc(algorithm.text) + '</code>' +
      (algorithm.postQuantum
        ? ' <span class="state-valid">' +
          t.html('consoleUsers.algorithmCell.postQuantum') + '</span>' : '') +
      (algorithm.insecure
        ? ' <span class="state-revoked">' +
          t.html('consoleUsers.algorithmCell.insecure') + '</span>' : '') +
      // THE POST-QUANTUM LANE (#643): a key created beside a classical one,
      // under the person's second user handle. A classical key, and every
      // key from before the lanes, says nothing more.
      (algorithm.lane === 'pqc'
        ? ' <span class="state-none">' +
          t.html('consoleUsers.algorithmCell.lanePqc') + '</span>' : '');
  }

  // A key's attestation, for its row (#105): what the statement proved, or
  // "claimed" where nothing was verified — the AAGUID then is only what the
  // authenticator data said.
  /**
   * Describes a WebAuthn key's attestation for its row: verified and
   * trusted or untrusted, or only claimed when nothing was verified.
   *
   * @param t - the page's translator
   * @param att - the key's recorded attestation, if any
   * @param aaguid - the authenticator's AAGUID, if any
   * @returns the description as HTML
   */
  static attestationCell(t, att, aaguid) {
    // The tooltips are built of plain-text pieces and escaped whole, as
    // they always were.
    if (!att || !att.verified) {
      return '<span class="state-none" title="' +
        kit.esc(t.text('consoleUsers.attestationCell.claimedTitle') +
                 (att && att.format
                   ? t.text('consoleUsers.attestationCell.formatPolicy',
                            { format: att.format, policy: att.policy })
                   : '') +
                 t.text('consoleUsers.attestationCell.claimedTitleAfter')) +
        '">' + t.html('consoleUsers.attestationCell.claimed') +
        (aaguid ? ' <code>' + kit.esc(aaguid) + '</code>' : '') + '</span>';
    }
    return '<span class="' + (att.trusted ? 'state-valid' : 'state-none') +
      '" title="' + kit.esc(t.text('consoleUsers.attestationCell.formatType',
                                   { format: att.format, type: att.type }) +
      (att.trusted
        ? (att.anchor === 'mds'
          ? t.text('consoleUsers.attestationCell.chainedMds')
          : t.text('consoleUsers.attestationCell.chainedAnchor'))
        : t.text('consoleUsers.attestationCell.notChained')) +
      (att.certificationLevel ? ', ' + att.certificationLevel : '') +
      '.') + '">' + (att.trusted
        ? t.html('consoleUsers.attestationCell.trusted')
        : t.html('consoleUsers.attestationCell.untrusted')) + '</span>' +
      (att.model ? ' — ' + kit.esc(att.model) : '') +
      ' <code>' + kit.esc(att.format) + '</code>' +
      UsersPage.androidRevocationText(t, att);
  }

  // THE ALGORITHMS A KEY'S ATTESTATION WAS SIGNED WITH (#941): the
  // statement's, then each certificate's from the leaf to the anchor, with
  // the whole marked post-quantum where every one of them is. Nothing for a
  // key that recorded none (before #941, or no attestation): the cell
  // already says "claimed" for those.
  static attestationAlgorithmsText(t, a) {
    if (!a || !a.recorded ||
        (!a.statement && !(a.certificates || []).length)) {
      return '';
    }
    const chain = (a.certificates || []).map(function (one) {
      return String(one.algorithm || '');
    }).filter(Boolean);
    const names = (a.statements && a.statements.length ? a.statements
                                                     : [])
      .concat(chain.length ? [chain.join(' \u2192 ')] : []);
    return '<div class="sub passkey-attestation-algorithms' +
      (a.postQuantum ? ' state-valid' : '') + '">' +
      t.html(a.postQuantum
        ? 'consoleUsers.attestationAlgorithms.postQuantum'
        : 'consoleUsers.attestationAlgorithms.signedWith') +
      ' <code>' + kit.esc(names.join('; ')) + '</code></div>';
  }

  // The complete RFC 4998 record is downloaded through the authenticated
  // management API, where it is an attachment with no-store headers.
  static attestationEvidenceLink(t, username, one) {
    if (!one || !one.attestation || !one.attestation.evidence) {
      return '';
    }
    const href = '/admin-api/passkey-report/evidence?username=' +
      encodeURIComponent(String(username || '')) + '&credentialId=' +
      encodeURIComponent(String(one.credentialId || ''));
    return '<div class="sub passkey-attestation-evidence"><a href="' +
      kit.esc(href) + '">' +
      t.html('consoleUsers.attestationEvidence') + '</a></div>';
  }

  // What Google's Android attestation status list said of an android-key
  // chain (#256): good, revoked or suspended with the serial, or unchecked
  // with why — and, for a key registered before the check, nothing to say.
  static androidRevocationText(t, att) {
    const r = att && att.androidRevocation;
    if (!att || att.format !== 'android-key') {
      return '';
    }
    if (!r) {
      return ' <small class="state-none">' +
        t.html('consoleUsers.androidRevocationText.unknown') + '</small>';
    }
    const status = String(r.status || 'unchecked');
    return ' <small class="' + (status === 'good' ? 'state-valid'
      : status === 'unchecked' ? 'state-none' : 'state-expired') + '">' +
      (status === 'good'
        ? t.html('consoleUsers.androidRevocationText.notRevoked')
        : status === 'unchecked'
          ? t.html('consoleUsers.androidRevocationText.unchecked',
                   { why: r.why || '' })
          : t.html('consoleUsers.androidRevocationText.revoked', {
              status: status.toUpperCase(), serial: r.serial || '' }) +
            (r.reason ? ' (' + kit.esc(r.reason) + ')' : '')) +
      (r.listVersion
        ? t.html('consoleUsers.androidRevocationText.list',
                 { version: r.listVersion })
        : '') + '</small>';
  }

  // ---------------------------------------------------------------------------
  // A PERSON'S CREDENTIALS: THEIR RFC 7523 AND RFC 7522 KEY PAIRS, ON THEIR OWN
  // PAGE (2026-09-13).
  //
  // The application page's Credentials section, for a person. Per profile:
  // every key pair on their entry (several since #1290) with its state and
  // where it came from, a Revoke form on each valid one, and the controls
  // that ADD one — issue one from this realm's certificate authority, or
  // upload a certificate the person already holds (this realm's alone, or
  // another authority's with its whole chain) — up to the cap.
  //
  // **THE SAME ACTIONS AND NOT NEW ONES.** Issue is `/admin/pki`'s `issue` with
  // `target=person`, posted to `/admin/pki/person` because what comes back is a
  // PRIVATE KEY and that route answers with a page rather than a redirect;
  // Upload is `upload-certificate` and Revoke is `revoke`, both to
  // `/admin/pki`. All three carry `from`, so the handler sends the reader back
  // here through userReturnTo(), and all three are `/admin-api/pki/{action}`
  // with no second operation — moving a form is not moving an action.
  //
  // **WHAT IS DIFFERENT FROM THE APPLICATION'S IS THE PRIVATE KEY.** An
  // application's is readable afterwards through `applications.view()`; a
  // person's is not readable by anybody, so this section says whether one is
  // held and the issue page is the one place it is ever shown.
  //
  // **THE CONTROLS NEED ADMIN WRITE AND ARE DRAWN ONLY FOR IT**, the
  // second-factor section's rule beside it: a button whose only outcome is the
  // gate's refusal is a control that can only fail.
  // ---------------------------------------------------------------------------
  /**
   * Draws a person's RFC 7523 and RFC 7522 key pairs, one per profile, with
   * the Admin Write forms that issue, upload or take one off through
   * /admin/pki.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param state - the person's credential state (storable, found,
   *   username, ca, purposes)
   * @param gate - the gate state; `write` draws the forms
   * @param back - the list to return to after an action
   * @returns the section as HTML
   */
  static userCredentialsSection(t, key, state, gate, back) {
    const PERSON_KEY_SOURCE_SENTENCES = personKeySourceSentences(t);
    const hidden = function (name, value) {
      return '<input type="hidden" name="' + name + '" value="' +
             kit.esc(value) +
             '">';
    };
    const heading = '<h2 id="credentials">' +
      t.html('consoleUsers.userCredentialsSection.heading') + '</h2>' +
      kit.note(t.html('consoleUsers.userCredentialsSection.lead'));
    // THE WHOLE SECTION IS ONE FRAME, as each certificate kind drawn below it
    // on Key pairs is: the profiles are frames inside it, and their forms
    // frames inside those.
    const frame = function (body) {
      return '<section class="secframe">' + body + '</section>';
    };
    if (!state.storable) {
      return frame(heading +
        kit.warn(t.html('consoleUsers.userCredentialsSection.noDirectory'),
                 t.text(
                   'consoleUsers.userCredentialsSection.noDirectoryLabel')));
    }
    if (!state.found) {
      return frame(heading +
        kit.note(t.html('consoleUsers.userCredentialsSection.noEntry',
                        { key: key })));
    }
    const username = state.username;
    const algOptions = state.ca.keyAlgorithms.map(function (one) {
      return '<option value="' + kit.esc(one.id) + '">' + kit.esc(one.label) +
             '</option>';
    }).join('');
    const reasons = (state.revocationReasons ||
                     ['cessationOfOperation', 'keyCompromise'])
      .map(function (one) {
        return '<option value="' + kit.esc(one) + '">' +
               (one === 'keyCompromise'
                 ? t.html(
                   'consoleUsers.userCredentialsSection.reasonCompromise')
                 : t.html(
                   'consoleUsers.userCredentialsSection.reasonCessation')) +
               '</option>';
      }).join('');
    const stateWord = function (one) {
      const words = {
        valid: t.html('consoleUsers.userCredentialsSection.stateValid'),
        expired: t.html('consoleUsers.userCredentialsSection.stateExpired'),
        revoked: t.html('consoleUsers.userCredentialsSection.stateRevoked'),
        superseded:
          t.html('consoleUsers.userCredentialsSection.stateSuperseded') };
      return '<span class="state-' + (one.state === 'valid' ? 'valid'
                                                            : 'none') + '">' +
             (words[one.state] || kit.esc(one.state)) + '</span>' +
             (one.reason ? ' <span class="sub">(' + kit.esc(one.reason) +
                           (one.revokedAt ? ', ' +
                             kit.esc(one.revokedAt.slice(0, 10)) : '') +
                           ')</span>' : '');
    };
    // SEVERAL KEY PAIRS PER PROFILE (#1290): a table of every one with its
    // state, a Revoke form on each valid row (Admin Write), and the issue
    // and upload forms that ADD one — replaced by a note at the cap, as the
    // portal's TLS card does.
    const purposeHtml = state.purposes.map(function (p) {
      const names = p.attributes;
      const anchor = 'credentials-' + p.id;
      const revokeForm = function (one) {
        return '<form method="post" action="/admin/pki">' +
          hidden('action', 'revoke') + hidden('target', 'person') +
          hidden('from', '/admin/users') + hidden('back', back) +
          hidden('identifier', username) + hidden('purpose', p.id) +
          hidden('handle', one.handle) +
          '<select name="reason" aria-label="' +
          kit.esc(t.text('consoleUsers.userCredentialsSection.reason')) +
          '">' + reasons + '</select> ' +
          '<button type="submit" class="danger"' +
          kit.tip(t.text('consoleUsers.userCredentialsSection.revokeTip')) +
          '>' +
            t.html('consoleUsers.userCredentialsSection.revoke') +
            '</button></form>';
      };
      const rows = p.keys.map(function (one) {
        const chain = one.chain.length
          ? '<ol>' + one.chain.map(function (link) {
              return '<li>' + ApplicationsPage.certificateCells(link, t) +
                     '</li>';
            }).join('') + '</ol>'
          : '<span class="state-none">' +
            t.html('consoleUsers.userCredentialsSection.noneStored') +
            '</span>';
        return '<tr><td>' + (one.label ? kit.esc(one.label) : '&mdash;') +
          '</td><td><code>' + kit.esc(one.handle || '—') + '</code>' +
          '<div class="sub">' + kit.esc(p.handleLabel) + '</div></td><td>' +
          '<code>' + kit.esc(one.source) + '</code><div class="sub">' +
          (PERSON_KEY_SOURCE_SENTENCES[one.source] || '') + '</div></td><td>' +
          stateWord(one) + '</td><td>' +
          kit.esc(one.notAfter ? one.notAfter.slice(0, 10) : '—') +
          '</td><td>' + (one.privateKeyHeld
            ? '<span class="state-valid">' +
              t.html('consoleUsers.userCredentialsSection.heldHere') +
              '</span>' +
              (state.sealsAtRest ?
                t.html('consoleUsers.userCredentialsSection.sealedAtRest') : '')
            : '<span class="state-none">' +
              t.html('consoleUsers.userCredentialsSection.notHeld') +
              '</span>') +
          '</td><td>' + ApplicationsPage.certificateCells(one.certificate, t) +
          '<details><summary>' +
            t.html('consoleUsers.userCredentialsSection.chain') +
            '</summary>' + chain +
          '</details></td>' +
          (gate.write ? '<td>' + (one.state === 'valid' ? revokeForm(one)
                                                       : '') + '</td>' : '') +
          '</tr>';
      }).join('');
      const table = p.keys.length
        ? '<table><thead><tr><th>' +
          t.html('consoleUsers.userCredentialsSection.thLabel') + '</th><th>' +
          t.html('consoleUsers.userCredentialsSection.handle') + '</th><th>' +
          t.html('consoleUsers.mfaSection.thSource') + '</th><th>' +
          t.html('consoleUsers.userCredentialsSection.thState') + '</th><th>' +
            t.html('consoleUsers.userCredentialsSection.thExpires') +
            '</th><th>' +
          t.html('consoleUsers.userCredentialsSection.privateKey') +
            '</th><th>' +
            t.html('consoleUsers.userCredentialsSection.certificate') +
            '</th>' +
          (gate.write ? '<th></th>' : '') + '</tr></thead><tbody>' + rows +
          '</tbody></table>' +
          '<p class="sub"><code>' + kit.esc(names.keys) + '</code>, <code>' +
          kit.esc(names.privateKey) + '</code></p>'
        : kit.note(t.html('consoleUsers.userCredentialsSection.noneHeld'));
      const assertsAs = '<p>' +
        t.html('consoleUsers.userCredentialsSection.assertsAs') +
        ' <span class="sub">(<code>' +
        kit.esc(names.issuer) + '</code>)</span>: ' +
        p.effectiveIssuers.map(function (iss) {
          return '<code>' + kit.esc(iss) + '</code>';
        }).join(', ') + (p.issuers.length ? ''
          : ' <span class="sub">' +
            t.html('consoleUsers.userCredentialsSection.ownName') +
            '</span>') + '</p>' +
        // The issuers are markup (each in its <code>), so the sentence is
        // two messages around them.
        (!p.held && p.issuers.length
          ? kit.note(
            t.html('consoleUsers.userCredentialsSection.declaredBefore') +
            p.issuers.map(function (iss) {
              return '<code>' + kit.esc(iss) + '</code>';
            }).join(', ') +
              t.html('consoleUsers.userCredentialsSection.declaredAfter'))
          : '');
      const managed = table + assertsAs;

      if (!gate.write) {
        return '<section class="secframe"><h3 id="' + anchor + '">' +
               kit.esc(p.label) + '</h3>' + managed + kit.note(
                 t.html('consoleUsers.userCredentialsSection.needsWrite')) +
               '</section>';
      }
      const labelField = function (suffix) {
        return '<label for="' + anchor + '-' + suffix + '-label">' +
          t.html('consoleUsers.userCredentialsSection.labelField') +
            '</label>' +
          '<input id="' + anchor + '-' + suffix + '-label" name="label" ' +
          'maxlength="40" placeholder="' +
          kit.esc(t.text('consoleUsers.userCredentialsSection.labelHint')) +
          '">';
      };
      // Each way to add a key pair is a frame of its own, headed, so the
      // issue form's fields and the upload form's (both carry a Name box)
      // cannot be read as one form.
      const subFrame = function (heading, body) {
        return '<div class="secframe"><h4>' + heading + '</h4>' + body +
               '</div>';
      };
      const issueForm = state.ca.available
        ? '<form method="post" action="/admin/pki/person">' +
          '<div class="formrow">' + hidden('action', 'issue') +
          hidden('target', 'person') + hidden('from', '/admin/users') +
          hidden('back', back) + hidden('identifier', username) +
          hidden('purpose', p.id) + labelField('issue') +
          '<label for="' + anchor + '-alg">' +
            t.html('consoleUsers.userCredentialsSection.keyAlgorithm') +
          '</label>' +
          '<select id="' + anchor + '-alg" name="leafKeyAlg">' +
          '<option value="">' +
            t.html('consoleUsers.userCredentialsSection.caDefault',
                   { alg: state.ca.keyAlg }) +
          '</option>' + algOptions + '</select>' +
          '<label for="' + anchor + '-days">' +
            t.html('consoleUsers.userCredentialsSection.days') + '</label>' +
          '<input type="number" id="' + anchor + '-days" name="days" min="1" ' +
          'value="' + kit.esc(String(state.ca.leafLifetimeDays)) + '">' +
          '<label for="' + anchor + '-issuer">' +
            t.html('consoleUsers.userCredentialsSection.declaredIssuer') +
          '</label>' +
          '<input id="' + anchor + '-issuer" name="issuer" placeholder="' +
          kit.esc(t.text('consoleUsers.userCredentialsSection.issuerHint')) +
          '">' +
          '<button type="submit">' +
            t.html('consoleUsers.userCredentialsSection.issue') + '</button>' +
          '</div></form>'
        : kit.note(
          t.html('consoleUsers.userCredentialsSection.noCaBefore') +
          '<a href="/admin/pki">' +
          t.html('consoleUsers.userCredentialsSection.buildOne') + '</a>' +
          t.html('consoleUsers.userCredentialsSection.noCaAfter'));

      const uploadForm = '<form method="post" action="/admin/pki">' +
        hidden('action', 'upload-certificate') + hidden('target', 'person') +
        hidden('from', '/admin/users') + hidden('back', back) +
        hidden('identifier', username) + hidden('purpose', p.id) +
        '<div class="formrow">' + labelField('upload') + '</div>' +
        '<div class="formrow"><label for="' + anchor + '-cert"' +
        kit.tip(t.text('consoleUsers.userCredentialsSection.certTip')) + '>' +
        t.html('consoleUsers.userCredentialsSection.certPem') +
        '</label><textarea id="' + anchor + '-cert" name="certificate" ' +
        'rows="6" required' +
        kit.tip(t.text('consoleUsers.userCredentialsSection.certAreaTip')) +
        ' placeholder="-----BEGIN ' +
        'CERTIFICATE-----"></textarea></div><div class="formrow"><label ' +
        'for="' + anchor + '-chain"' +
        kit.tip(t.text('consoleUsers.userCredentialsSection.chainTip')) +
        '>' +
          t.html('consoleUsers.userCredentialsSection.chainPem') +
          '</label><textarea id="' + anchor +
        '-chain" name="chain" rows="6"' +
        kit.tip(t.text('consoleUsers.userCredentialsSection.chainAreaTip')) +
        ' placeholder="-----BEGIN ' +
        'CERTIFICATE-----"></textarea></div><div class="formrow"><button ' +
        'type="submit"' +
        kit.tip(t.text('consoleUsers.userCredentialsSection.uploadTip')) +
        '>' +
          t.html('consoleUsers.userCredentialsSection.upload') +
          '</button></div></form>';

      // One frame per profile: its key pairs, what it asserts as, and the
      // forms that add one.
      return '<section class="secframe"><h3 id="' + anchor + '">' +
             kit.esc(p.label) + '</h3>' +
             managed + '<h4>' +
               t.html('consoleUsers.userCredentialsSection.addHeading') +
               '</h4>' +
             (p.atCap
               ? kit.note(
                 t.html('consoleUsers.userCredentialsSection.atCap',
                        { max: String(state.maxPerPerson) }))
               : kit.note(t.html('consoleUsers.userCredentialsSection.addNote',
                            { max: String(state.maxPerPerson) })) +
                 subFrame(t.html(
                   'consoleUsers.userCredentialsSection.issueHeading'),
                          issueForm) +
                 subFrame(t.html(
                   'consoleUsers.userCredentialsSection.uploadHeading'),
                          uploadForm)) +
             '</section>';
    }).join('');
    return frame(heading + purposeHtml +
      (state.selfService
        ? kit.note(t.html('consoleUsers.userCredentialsSection.selfService'))
        : ''));
  }

  // ---------------------------------------------------------------------------
  // RESET A PASSWORD, ISSUE A RESET LINK, DISABLE PASSKEYS, DISABLE OR REQUIRE
  // MFA — ON THE PERSON'S OWN PAGE (2026-09-13).
  //
  // Six controls over six actions on `usersAction()`
  // (`admin-core/admin_actions.ts` argues each), posted to `/admin/users` with
  // `from=user` so the reader lands back here, and mirrored at
  // `POST /admin-api/users/{action}`.
  //
  // **A RESET ANSWERS WITH A PAGE**, because what it hands back exists once —
  // see the users action endpoint. **EVERY CONTROL IS DRAWN FOR ADMIN WRITE
  // ONLY**, the rule the two sections above follow: a button whose only outcome
  // is the gate's refusal is a control that can only fail. And a control that
  // cannot do anything for THIS person is not drawn at all — no Disable
  // passkeys button for somebody with no primary key — with a sentence saying
  // why it is absent.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // THE PERSON'S FEDERATION LINKS (#109, 2026-09-22): which partner's subject
  // signs them in, through which relationship. A table with a Remove per link,
  // and a form to add one — the console half of `POST /admin-api/users/
  // federation-link` and `/federation-unlink` (rule 7), both of which reach
  // `admin-core/admin_actions.ts`'s federationLinkAction(). Paged, like every
  // list on this page.
  // ---------------------------------------------------------------------------
  /**
   * Draws a person's federation links, paged, with a Remove per link and a
   * form to add one for Admin Write.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param page - the page of links, with its paging
   * @param gate - the gate state; `write` draws the forms
   * @param back - the list to return to after an action
   * @param params - the page's query, for the pager's links
   * @param relationships - the service-provider relationships a link may
   *   name (`fedId`, `fedPeer`)
   * @returns the section as HTML
   */
  static userFederationLinksSection(t, key, page, gate, back, params,
                                    relationships) {
    const heading = '<h2 id="federation-links">' +
      t.html('consoleUsers.federationLinks.heading') + '</h2>' +
      kit.note(t.html('consoleUsers.federationLinks.lead'));
    const nav = kit.pageNavPair('/admin/users', params, page.paging, t);
    const form = function (action, fields, label, danger) {
      return '<form method="post" action="/admin/users">' +
        '<input type="hidden" name="action" value="' + kit.esc(action) + '">' +
        '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
        '<input type="hidden" name="from" value="user">' +
        '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
        fields + '<div class="formrow"><button' +
        (danger ? ' class="danger"' : '') + '>' + kit.esc(label) +
        '</button></div></form>';
    };
    const rows = page.shown.length
      ? '<table><tr><th>' +
        t.html('consoleUsers.federationLinks.thRelationship') +
        '</th><th>' + t.html('consoleUsers.mfaSection.issuer') +
        '</th><th>' + t.html('consoleUsers.mfaSection.thSubject') + '</th>' +
        '<th></th></tr>' + page.shown.map(function (one) {
          return '<tr><td><code>' + kit.esc(one.relationship) + '</code>' +
            (one.relationshipExists ? ''
              : ' <span class="sub">' +
                t.html('consoleUsers.federationLinks.noSuch') +
                '</span>') +
            '</td><td><code>' + kit.esc(one.issuer) + '</code></td>' +
            '<td><code>' + kit.esc(one.subject) + '</code></td><td>' +
            (gate.write
              ? form('federation-unlink', '<input type="hidden" name="link" ' +
                     'value="' + kit.esc(one.link) + '">',
                     t.text('consoleUsers.mfaSection.remove'), true)
              : '') + '</td></tr>';
        }).join('') + '</table>'
      : kit.note(t.html('consoleUsers.federationLinks.none'));
    if (!gate.write) {
      return heading + nav.head + rows + nav.foot +
        kit.note(t.html('consoleUsers.federationLinks.needsWrite'));
    }
    // The issuer's placeholder was drawn unescaped (its apostrophe as
    // itself), so it is drawn as markup: a translation holds no quote.
    const add = relationships.length
      ? kit.frame('<h3>' + t.html('consoleUsers.federationLinks.linkHeading') +
        '</h3>' +
        form('federation-link',
          '<div class="formrow"><label>' +
          t.html('consoleUsers.federationLinks.thRelationship') +
          ' <select ' +
          'name="relationship">' + relationships.map(function (one) {
            return '<option value="' + kit.esc(one.fedId) + '">' +
              kit.esc(one.fedId) + ' — ' +
              kit.esc(one.fedPeer ||
                t.text('consoleUsers.federationLinks.noPartner')) +
              '</option>';
          }).join('') + '</select></label></div>' +
          '<div class="formrow"><label>' +
          t.html('consoleUsers.mfaSection.thSubject') + ' <input ' +
          'type="text" ' +
          'name="subject" size="42"' +
          kit.tip(t.text('consoleUsers.federationLinks.subjectTip')) +
          '></label>' +
          '</div><div class="formrow"><label>' +
          t.html('consoleUsers.mfaSection.issuer') + ' <input type="text" ' +
          'name="issuer" size="42" placeholder="' +
          t.html('consoleUsers.federationLinks.issuerHint') +
          '"></label></div>',
          t.text('consoleUsers.federationLinks.link'), false))
      : kit.note(t.html('consoleUsers.federationLinks.noRelationship'));
    return heading + nav.head + rows + nav.foot + add;
  }

  // ---------------------------------------------------------------------------
  // THE PERSON'S UMA 2.0 (#1195): the resources they own, the shares in
  // their document, the permissions they hold in live RPTs, and what waits
  // for them — `uma/uma_console.ts`'s `personView()`, as `uma` in
  // /admin-api/users?user=. Read only: a person's document is theirs to
  // edit, and an RPT is revoked on /admin/uma, which each list links to.
  // ---------------------------------------------------------------------------
  // THE IMPORT / EXPORT TAB (2026-11-14), the application page's
  // `applicationLdifSection()` for a person. Export writes this person's
  // entry as an LDIF file: the attributes a create takes, and their
  // credential material only when the box is ticked — and then UNENCRYPTED,
  // which the box says. Import creates a person from such a file in this
  // realm and never overwrites one: the file names its own username, which
  // is refused when it is already here, so importing from this page cannot
  // touch the person the page is about. Both post to /admin/users as every
  // form on this page does; the export's answer is a file the runtime saves.
  /**
   * Draws a person's Import / export tab: export to LDIF, with or without
   * credential material, and import from LDIF.
   *
   * @param t - the page's translator
   * @param key - the person, as the page names them
   * @param gate - `{ write }`, whether the reader holds Admin Write
   * @param back - the list view to come back to
   * @returns the tab's HTML
   */
  static userLdifSection(t, key, gate, back) {
    if (!gate.write) {
      return kit.frame('<h2>' + t.html('consoleUsers.ldif.heading') + '</h2>' +
        kit.note(t.html('consoleUsers.ldif.needsWrite')));
    }
    const carry = '<input type="hidden" name="from" value="user">' +
      '<input type="hidden" name="back" value="' + kit.esc(back) + '">';
    // Export and import, each a frame (`secframe`, rcbj 2026-11-16).
    return kit.frame('<h2>' + t.html('consoleUsers.ldif.exportHeading') +
      '</h2>' +
      kit.note(t.html('consoleUsers.ldif.exportIntro')) +
      '<form method="post" action="/admin/users">' + carry +
      '<input type="hidden" name="action" value="export-ldif">' +
      '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
      '<div class="formrow"><label>' +
      '<input type="checkbox" name="credentials" value="on"> ' +
      t.html('consoleUsers.ldif.withCredentials') + '</label></div>' +
      kit.note(t.html('consoleUsers.ldif.credentialsWarning')) +
      '<div class="formrow"><button type="submit">' +
      t.html('consoleUsers.ldif.export') + '</button></div></form>') +
      kit.frame('<h2>' + t.html('consoleUsers.ldif.importHeading') +
      '</h2>' +
      kit.note(t.html('consoleUsers.ldif.importIntro')) +
      '<form method="post" action="/admin/users" ' +
      'enctype="multipart/form-data">' + carry +
      '<input type="hidden" name="action" value="import-ldif">' +
      '<div class="formrow"><label for="user-ldif-file">' +
      t.html('consoleUsers.ldif.file') + '</label>' +
      '<input type="file" id="user-ldif-file" name="file" ' +
      'accept=".ldif,text/plain,text/x-ldif"></div>' +
      '<div class="formrow"><label for="user-ldif-text">' +
      t.html('consoleUsers.ldif.paste') + '</label>' +
      '<textarea id="user-ldif-text" name="ldif" rows="8" cols="60">' +
      '</textarea></div>' +
      '<div class="formrow"><button type="submit">' +
      t.html('consoleUsers.ldif.import') + '</button></div></form>');
  }

  // ---------------------------------------------------------------------------
  // THE DELETE TAB (rcbj, 2026-11-16), the application page's Remove tab for
  // a person: `POST /admin-api/users/delete`, the directory's one person
  // delete. It cannot be undone, so the button is held by a REQUIRED
  // checkbox — the service account's Make arrangement: the browser refuses
  // the submit until it is ticked, with no script of this page's own. The
  // box has no name, so it is the reader's confirmation and not a member of
  // the request. A deleted person's page is gone, so the answer lands on the
  // list (`WebAnswers.landing()`).
  // ---------------------------------------------------------------------------
  /**
   * Draws a person's Delete tab: what a delete ends, and the confirmed form.
   *
   * @param t - the page's translator
   * @param key - the person, as the page names them
   * @param gate - `{ write }`, whether the reader holds Admin Write
   * @param back - the list view to come back to
   * @returns the tab's HTML
   */
  static userDeleteSection(t, key, gate, back) {
    const heading = '<h2>' + t.html('consoleUsers.delete.heading') + '</h2>';
    if (!gate.write) {
      return heading + kit.note(t.html('consoleUsers.delete.needsWrite'));
    }
    return heading +
      '<div class="warn" id="user-delete-warning">' +
      t.html('consoleUsers.delete.note', { key: key }) + '</div>' +
      '<form method="post" action="/admin/users">' +
      '<input type="hidden" name="action" value="delete">' +
      '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
      '<input type="hidden" name="from" value="user">' +
      '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
      '<div class="formrow"><label><input type="checkbox" ' +
      'id="user-delete-confirm" required> ' +
      t.html('consoleUsers.delete.confirm', { key: key }) +
      '</label></div>' +
      '<div class="formrow"><button type="submit" class="danger" title="' +
      kit.esc(t.text('consoleUsers.delete.buttonTitle')) + '">' +
      t.html('consoleUsers.delete.button') + '</button></div></form>' +
      kit.note(t.html('consoleUsers.delete.refusals'));
  }

  /**
   * Draws a person's UMA tab.
   *
   * @param t - the page's translator
   * @param key - the person
   * @param uma - `{ resources, shares, held, pending }`, or null
   * @returns the tab's HTML
   */
  static userUmaSection(t, key, uma) {
    const esc = kit.esc;
    const heading = '<h2 id="uma">' +
      t.html('consoleUsers.userUmaSection.heading') + '</h2>' +
      kit.note(t.html('consoleUsers.userUmaSection.lead'));
    if (!uma) {
      return heading + kit.note(t.html('consoleUsers.userUmaSection.off'));
    }
    const none = '<span class="sub">' +
      t.html('consoleUsers.secondFactorCell.none') + '</span>';
    const permissions = function (list) {
      return (list || []).map(function (p) {
        return '<code>' + esc(p.name || p.resource) + '</code> ' +
          '<span class="sub">' + esc((p.scopes || []).join(', ')) +
          '</span>';
      }).join('<br>') || none;
    };
    const resources = uma.resources.length
      ? '<ul>' + uma.resources.map(function (row) {
        return '<li><code>' + esc(row.name || row.id) + '</code> ' +
          '<span class="sub">' + esc(row.resourceServer) + ' · ' +
          esc(row.scopes.join(', ')) + '</span></li>';
      }).join('') + '</ul>' : '<p>' + none + '</p>';
    const shares = uma.shares.length
      ? '<ul>' + uma.shares.map(function (share) {
        const r = share.recipient || {};
        return '<li><code>' + esc(share.resource) + '</code> ' +
          esc((share.scopes || []).join(', ')) + ' → ' + esc(r.kind || '') +
          ' ' + esc(r.label || r.value || '') + '</li>';
      }).join('') + '</ul>' : '<p>' + none + '</p>';
    const held = uma.held.length
      ? '<table><tr><th>jti</th><th>' +
        t.html('consoleUsers.userTokenTable.thClient') + '</th><th>' +
        t.html('consoleUsers.userUmaSection.thPermissions') + '</th></tr>' +
        uma.held.map(function (row) {
          return '<tr><td><code>' + esc(row.jti) + '</code></td><td><code>' +
            esc(row.client) + '</code></td><td>' +
            permissions(row.permissions) + '</td></tr>';
        }).join('') + '</table>' : '<p>' + none + '</p>';
    const pending = uma.pending.length
      ? '<ul>' + uma.pending.map(function (row) {
        return '<li>' + esc(row.requester) + ' · <code>' + esc(row.client) +
          '</code> · ' + permissions(row.permissions) + '</li>';
      }).join('') + '</ul>' : '<p>' + none + '</p>';
    return heading +
      kit.frame('<h3>' + t.html('consoleUsers.userUmaSection.resources') +
                '</h3>' + resources) +
      kit.frame('<h3>' + t.html('consoleUsers.userUmaSection.shares') +
                '</h3>' + shares) +
      kit.frame('<h3>' + t.html('consoleUsers.userUmaSection.held') +
                '</h3>' + held) +
      kit.frame('<h3>' + t.html('consoleUsers.userUmaSection.pending') +
                '</h3>' + pending) +
      '<p class="links"><a href="/admin/uma?owner=' +
      encodeURIComponent(key) + '#uma-tab-owner">' +
      t.html('consoleUsers.userUmaSection.open') + '</a></p>';
  }

  // ---------------------------------------------------------------------------
  // THE PERSON'S GNAP GRANTS (#432 phase 7, 2026-10-03): every grant they are
  // the resource owner of — approved at an interaction, or acted on through a
  // verified assertion — with the rights it holds, the tokens issued under
  // it, why it ended, and a Revoke for one with something live left. The
  // facts are `gnap/gnap_console.ts`'s `personGrantsView()` through
  // `admin_views.ts` (`gnapGrants` in /admin-api/users?user=), the same view
  // the person's own /portal/gnap draws; Revoke posts to /admin/gnap's
  // `revoke-grant` naming the person too, so a stale page cannot end a
  // stranger's grant (STS-GNAP-0792), and lands back on this tab.
  // ---------------------------------------------------------------------------
  /**
   * Draws a person's GNAP grants tab: each grant they are the resource owner
   * of, its rights, tokens and finalization, and a Revoke (#432 phase 7).
   *
   * @param t - the page's translator
   * @param key - the person
   * @param gnap - `{ rows, paging, cells }` from the view
   * @param gate - the console gate's state for this request
   * @param params - the page's query, for the paging links
   * @returns the tab's HTML
   */
  static userGnapGrantsSection(t, key, gnap, gate, params) {
    const view = gnap || { rows: [], paging: null, cells: null };
    const when = function (seconds) {
      return seconds ? kit.whenText(seconds * 1000) : '—';
    };
    const rightText = function (right) {
      if (typeof right === 'string') {
        return '<code>' + kit.esc(right) + '</code>';
      }
      const parts = [];
      ['actions', 'locations', 'datatypes', 'privileges'].forEach(
          function (dimension) {
        if (Array.isArray(right[dimension]) && right[dimension].length) {
          parts.push(dimension + ': ' + right[dimension].join(', '));
        }
      });
      if (right.identifier) {
        parts.push('identifier: ' + right.identifier);
      }
      if (right.limits !== undefined) {
        parts.push('limits: ' + JSON.stringify(right.limits));
      }
      return '<code>' + kit.esc(right.type || '') + '</code>' +
        (parts.length ? ' <span class="sub">' + kit.esc(parts.join('; ')) +
                        '</span>' : '');
    };
    const heading = '<h2 id="gnap-grants">' +
      t.html('consoleUsers.userGnapGrantsSection.heading') + '</h2>' +
      kit.note(t.html('consoleUsers.userGnapGrantsSection.lead')) +
      (view.cells && view.cells.multiCell
        ? kit.note(t.html('consoleUsers.userGnapGrantsSection.thisCell',
                          { cell: view.cells.cell }) + ' ' +
                    kit.esc(view.cells.note))
        : '');
    if (!view.rows.length) {
      return heading +
        kit.note(t.html('consoleUsers.userGnapGrantsSection.none'));
    }
    const nav = view.paging
      ? kit.pageNavPair('/admin/users', params,
                         Object.assign({}, view.paging,
                                       { param: 'gnapGrantsPage' }), t)
      : { head: '', foot: '' };
    const rows = '<table><tr><th>' +
      t.html('consoleUsers.userGnapGrantsSection.thGrant') + '</th><th>' +
      t.html('consoleUsers.userTokenTable.thClient') + '</th><th>' +
      t.html('consoleUsers.userTokenTable.thState') + '</th>' +
      '<th>' + t.html('consoleUsers.userGnapGrantsSection.thRights') +
      '</th><th>' + t.html('consoleUsers.body.thTokens') + '</th><th>' +
      t.html('consoleUsers.userGnapGrantsSection.thLifetime') +
      '</th><th></th></tr>' +
      view.rows.map(function (row) {
        const tokens = row.tokens.length
          ? row.tokens.map(function (token) {
              return kit.esc((token.label ? token.label + ' · ' : '') +
                              token.format + ' · ' + token.state) +
                ' <span class="sub">' +
                t.html('consoleUsers.userGnapGrantsSection.until',
                       { when: when(token.expiresAt) }) +
                '</span>';
            }).join('<br>')
          : '<span class="sub">' +
            t.html('consoleUsers.secondFactorCell.none') + '</span>';
        const control = row.revocable && gate.write
          ? '<form method="post" action="/admin/gnap">' +
            '<input type="hidden" name="action" value="revoke-grant">' +
            '<input type="hidden" name="grant" value="' + kit.esc(row.id) +
            '"><input type="hidden" name="user" value="' + kit.esc(key) +
            '"><button type="submit" class="danger">' +
            t.html('consoleUsers.userTokenTable.revoke') + '</button></form>'
          : '';
        return '<tr><td><code>' + kit.esc(row.id) + '</code></td>' +
          '<td><a href="/admin/applications?application=' +
          encodeURIComponent(row.client || '') + '">' +
          kit.esc(row.clientName || row.client || '') + '</a></td>' +
          '<td>' + kit.esc(row.state) +
          (row.finalization ? '<div class="sub">' +
            kit.esc(row.finalization.reason) + '</div>' : '') + '</td>' +
          '<td>' + (row.rights.map(rightText).join('<br>') || '—') +
          '<div class="sub">' + kit.esc(row.rightsAre) + '</div></td>' +
          '<td>' + tokens + '</td><td>' +
          kit.esc(when(row.grantExpiresAt)) + '</td><td>' + control +
          '</td></tr>';
      }).join('') + '</table>';
    return heading + nav.head + rows + nav.foot +
      (gate.write ? ''
        : kit.note(t.html('consoleUsers.userGnapGrantsSection.needsWrite')));
  }

  // ---------------------------------------------------------------------------
  // THE PERSON'S KERBEROS ACCOUNT (#59, 2026-09-22): the principal, what this
  // realm's KDC holds for them — the PUBLIC half, never a key — and "Reset
  // password and download keytab".
  //
  // **THE ONE CONTROL IS A PASSWORD RESET**, and the section says so before
  // the button does. A keytab is derived from a password in hand and this
  // service holds none of this person's, so the only password an
  // administrator can derive one from is a password they set now — typed, or
  // generated and never shown (`kerberos/krb5_person_keys.ts`,
  // `personKeytab()`). The form posts to `/admin/kerberos/principals`, the
  // page every other Kerberos key act goes through, and whose answer is the
  // shown-once keytab page.
  // ---------------------------------------------------------------------------
  /**
   * Draws a person's Kerberos account (principal and key facts, never a
   * key) and, for Admin Write on an enabled account, the form that resets
   * their password and downloads a keytab.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param kerberos - the realm's KDC and this person's key state
   * @param gate - the gate state; `write` draws the form
   * @returns the section as HTML
   */
  static userKerberosSection(t, key, kerberos, gate) {
    const heading = '<h2 id="kerberos">Kerberos</h2>';
    if (!kerberos || !kerberos.kdc) {
      return kit.frame(heading +
        kit.note(t.html('consoleUsers.userKerberosSection.noKdc', {
          realm: (kerberos && kerberos.trustRealm) || '',
          reason: (kerberos && kerberos.reason) ||
            t.text('consoleUsers.userKerberosSection.krb5Off') })));
    }
    if (!kerberos.person) {
      return kit.frame(heading +
        kit.note(t.html('consoleUsers.userKerberosSection.noEntry')));
    }
    const keys = kerberos.keys;
    const etypeList = function (etypes) {
      return (etypes || []).map(function (one) {
        return '<code>' + kit.esc(one.name) + '</code>';
      }).join(' ');
    };
    const state = '<table class="key">' +
      '<tr><th>' + t.html('consoleUsers.userKerberosSection.principal') +
      '</th><td><code>' + kit.esc(kerberos.principal) +
      '</code></td></tr>' +
      '<tr><th>KDC</th><td>' + (kerberos.productKdc
        ? t.html('consoleUsers.userKerberosSection.productKdc')
        : t.html('consoleUsers.userKerberosSection.developmentKdc')) +
      '</td></tr>' +
      (kerberos.productKdc
        ? '<tr><th>' + t.html('consoleUsers.userKerberosSection.keys') +
          '</th><td>' + (keys
            ? 'kvno ' + kit.esc(String(keys.kvno)) + ' ' +
              etypeList(keys.etypes) + (keys.current ? ''
                : ' — <span class="state-invalid">' +
                  t.html('consoleUsers.userKerberosSection.notCurrent') +
                  '</span>' +
                  t.html('consoleUsers.userKerberosSection.refusedUntil')) +
              (keys.derivedAt ? '<br><span class="sub">' +
                t.html('consoleUsers.userKerberosSection.derived',
                       { at: keys.derivedAt }) +
                (keys.derivedOn
                  ? t.html('consoleUsers.userKerberosSection.derivedOn',
                           { on: keys.derivedOn })
                  : '') + '</span>' : '')
            : '<span class="state-none">' +
              t.html('consoleUsers.userKerberosSection.noneYet') +
              '</span>' +
              t.html('consoleUsers.userKerberosSection.getThem')) +
          '</td></tr>' +
          '<tr><th>' + t.html('consoleUsers.userKerberosSection.previous') +
          '</th><td>' + (keys &&
            keys.retained.length
            ? keys.retained.map(function (one) {
                return 'kvno ' + kit.esc(String(one.kvno)) +
                       t.html('consoleUsers.userKerberosSection.retainedUntil',
                              { at: one.expiresAt });
              }).join('<br>')
            : '<span class="state-none">' +
              t.html('consoleUsers.secondFactorCell.none') + '</span>') +
          '</td></tr>'
        : '') +
      (kerberos.keytab
        ? '<tr id="keytab-state" data-status="' +
          kit.esc(kerberos.keytab.status) + '"><th>' +
          t.html('consoleUsers.userKerberosSection.keytab') + '</th><td>' +
          (kerberos.keytab.status === 'current' ? '' :
            '<span class="state-invalid">') +
          t.html(kerberos.keytab.status === 'out-of-date'
            ? 'consoleUsers.userKerberosSection.keytabOutOfDate'
            : (kerberos.keytab.status === 'will-expire'
              ? 'consoleUsers.userKerberosSection.keytabWillExpire'
              : (kerberos.keytab.status === 'may-expire'
                ? 'consoleUsers.userKerberosSection.keytabMayExpire'
                : 'consoleUsers.userKerberosSection.keytabCurrent')), {
            kvno: String(kerberos.keytab.exportedKvno),
            current: String(kerberos.keytab.currentKvno),
            at: String(kerberos.keytab.exportedAt || '') }) +
          (kerberos.keytab.status === 'current' ? '' : '</span>') +
          '</td></tr>'
        : '') +
      (kerberos.disabled
        ? '<tr><th>' + t.html('consoleUsers.userKerberosSection.account') +
          '</th><td><strong class="state-expired">' +
          t.html('consoleUsers.userKerberosSection.disabled') +
          '</strong>' +
          t.html('consoleUsers.userKerberosSection.revoked') + '</td></tr>'
        : '') +
      '</table>';
    const why = kit.note(t.html('consoleUsers.userKerberosSection.why'));
    if (!gate.write) {
      return kit.frame(heading + state + why +
        kit.note(t.html('consoleUsers.userKerberosSection.needsWrite')));
    }
    if (kerberos.disabled) {
      return kit.frame(heading + state + why +
        kit.note(t.html('consoleUsers.userKerberosSection.enableFirst')));
    }
    const form = '<h3>' +
      t.html('consoleUsers.userKerberosSection.resetHeading') +
      '</h3>' +
      kit.warn(t.html('consoleUsers.userKerberosSection.resetWarn',
                      { key: key })) +
      '<form method="post" action="/admin/kerberos/principals">' +
      '<input type="hidden" name="action" value="reset-person-keytab">' +
      '<input type="hidden" name="username" value="' + kit.esc(key) + '">' +
      '<input type="hidden" name="from" value="user">' +
      '<div class="formrow"><label for="krb5-keytab-password"' +
      kit.tip(t.text('consoleUsers.userKerberosSection.passwordTip')) + '>' +
      t.html('consoleUsers.userKerberosSection.newPassword') +
      '</label><input type="password" id="krb5-keytab-password" ' +
      'name="password" autocomplete="new-password" size="30"' +
      kit.tip(t.text('consoleUsers.userKerberosSection.passwordAreaTip')) +
      '></div>' +
      '<div class="formrow"><label' +
      kit.tip(t.text('consoleUsers.userKerberosSection.randomTip')) +
      '><input type="checkbox" name="random" ' +
      'value="true"> ' + t.html('consoleUsers.userKerberosSection.random') +
      '</label></div>' +
      '<div class="formrow"><button class="danger" type="submit" title="' +
      kit.esc(t.text('consoleUsers.userKerberosSection.resetTitle')) + '">' +
      t.html('consoleUsers.userKerberosSection.resetHeading') +
      '</button></div></form>';
    // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the tab is one
    // frame, and the reset a frame inside it.
    return kit.frame(heading + state + why + kit.frame(form));
  }

  /**
   * The person's language document, parsed from the directory dump.
   * A browser module has no logger: an unreadable document is drawn as
   * unreadable so the page still opens.
   *
   * @param json - `GET /admin-api/users`'s answer for one person
   * @returns the document, `{ unreadable: true }`, or null
   */
  static claimsDocument(json) {
    const attrs = json && json.ldap && json.ldap.entry &&
      json.ldap.entry.attributes;
    const raw = attrs && attrs.stslocalizedclaims;
    if (raw == null || raw === '') {
      return null;
    }
    const text = Array.isArray(raw) ? raw[0] : raw;
    if (!text) {
      return null;
    }
    try {
      const parsed = JSON.parse(String(text));
      if (parsed && typeof parsed === 'object' &&
          !Array.isArray(parsed)) {
        return parsed;
      }
      return { unreadable: true };
    } catch {
      // A browser module has no logger. The card draws the sentence.
      return { unreadable: true };
    }
  }

  /**
   * The claim-language card on a person's Contact tab (#1328). One cell
   * at a time. The fields are flat, so an address's six members are
   * always shown and the note says when they apply.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param gate - the gate state; `write` draws the forms
   * @param back - the list to return to after an action
   * @param localized - `claimsDocument()`'s answer
   * @returns the card as HTML
   */
  static localizedClaimsCard(t, key, gate, back, localized) {
    const names = ['name', 'given_name', 'family_name', 'middle_name',
      'nickname', 'address', 'profile', 'website'];
    const members = ['formatted', 'street_address', 'locality', 'region',
      'postal_code', 'country'];
    const hidden = '<input type="hidden" name="action" ' +
      'value="set-localized-claims">' +
      '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
      '<input type="hidden" name="from" value="user">' +
      '<input type="hidden" name="back" value="' + kit.esc(back) + '">';
    let rows = '';
    if (localized && localized.unreadable) {
      rows = '<p class="sub">' +
        t.html('consoleUsers.personFieldsSection.claimLocalesUnreadable') +
        '</p>';
    } else if (localized) {
      names.forEach(function (claim) {
        const bag = localized[claim];
        if (!bag || typeof bag !== 'object') {
          return;
        }
        Object.keys(bag).forEach(function (tag) {
          const value = bag[tag];
          let shown = '';
          if (claim === 'address' && value && typeof value === 'object') {
            shown = members.map(function (member) {
              return value[member]
                ? kit.esc(member) + ': ' + kit.esc(String(value[member]))
                : '';
            }).filter(Boolean).join('<br>');
          } else if (typeof value === 'string') {
            shown = kit.esc(value);
          }
          if (!shown) {
            return;
          }
          rows += '<tr><td><code>' + kit.esc(claim) + '</code></td>' +
            '<td><code>' + kit.esc(tag) + '</code></td><td>' + shown +
            '</td><td>' + (gate.write
              ? '<form method="post" action="/admin/users">' + hidden +
                '<input type="hidden" name="claim" value="' +
                kit.esc(claim) + '">' +
                '<input type="hidden" name="locale" value="' +
                kit.esc(tag) + '">' +
                '<input type="hidden" name="remove" value="true">' +
                '<button type="submit">' +
                t.html('consoleUsers.personFieldsSection.' +
                       'claimLocalesRemove') +
                '</button></form>'
              : '') + '</td></tr>';
        });
      });
    }
    const options = names.map(function (claim) {
      return '<option value="' + claim + '">' + claim + '</option>';
    }).join('');
    const addressLabels = {
      formatted: 'claimLocalesFormatted',
      street_address: 'claimLocalesStreet',
      locality: 'claimLocalesLocality',
      region: 'claimLocalesRegion',
      postal_code: 'claimLocalesPostal',
      country: 'claimLocalesCountry'
    };
    const address = members.map(function (member) {
      return '<label for="clc-' + member + '">' +
        t.html('consoleUsers.personFieldsSection.' +
               addressLabels[member]) +
        '</label><input type="text" id="clc-' + member + '" name="' +
        member + '" maxlength="4000" autocomplete="off">';
    }).join('');
    const table = rows && rows.charAt(0) === '<' &&
      rows.indexOf('<tr>') === 0
      ? '<table><tr><th>' +
        t.html('consoleUsers.personFieldsSection.claimLocalesClaim') +
        '</th><th>' +
        t.html('consoleUsers.personFieldsSection.claimLocalesLocale') +
        '</th><th>' +
        t.html('consoleUsers.personFieldsSection.claimLocalesValue') +
        '</th><th></th></tr>' + rows + '</table>'
      : (rows || '<p class="sub">' +
         t.html('consoleUsers.personFieldsSection.claimLocalesNone') +
         '</p>');
    const form = gate.write
      ? '<form method="post" action="/admin/users">' + hidden +
        '<div class="formrow"><label for="clc-claim">' +
        t.html('consoleUsers.personFieldsSection.claimLocalesClaim') +
        '</label><select id="clc-claim" name="claim" required>' +
        options + '</select></div>' +
        '<div class="formrow"><label for="clc-locale">' +
        t.html('consoleUsers.personFieldsSection.claimLocalesLocale') +
        '</label><input type="text" id="clc-locale" name="locale" ' +
        'size="16" maxlength="64" required autocomplete="off"></div>' +
        '<div class="formrow"><label for="clc-value">' +
        t.html('consoleUsers.personFieldsSection.claimLocalesValue') +
        '</label><input type="text" id="clc-value" name="value" ' +
        'size="34" maxlength="4000" autocomplete="off"></div>' +
        '<p class="note">' +
        t.html('consoleUsers.personFieldsSection.claimLocalesAddressNote') +
        '</p>' + address +
        '<p><button type="submit">' +
        t.html('consoleUsers.personFieldsSection.claimLocalesSave') +
        '</button></p></form>'
      : '';
    return '<h3 id="claim-languages">' +
      t.html('consoleUsers.personFieldsSection.claimLocalesHeading') +
      '</h3><p class="sub">' +
      t.html('consoleUsers.personFieldsSection.claimLocalesIntro') +
      '</p>' + table + form;
  }

  // ---------------------------------------------------------------------------
  // A PERSON'S ATTRIBUTES AS A TYPED FIELD GRID (rcbj, 2026-10-01), the
  // application page's model: one sub-tab per group of
  // `ldap/person_editor.ts`'s FIELD_GROUPS, each its own form with its own
  // Save, a single value a text box and a list one box per value with + and
  // the bin, an example of a valid value as every box's placeholder and the
  // attribute's sentence as its tooltip.
  //
  // **It posts to `/admin/users/edit`**, for `/admin/applications/edit`'s
  // reason: a refused save comes back to THIS page with every box as the
  // reader left it, and "+" and the bin redraw it with one box more or fewer
  // and write nothing. Save is `update-fields`, the action
  // `POST /admin-api/users/update-fields` calls, so every rule a one-attribute
  // edit holds still holds. `present` names every field the tab drew, so a
  // box emptied on the page clears it.
  //
  // **The address is not a field**: `set-mail` marks what it writes verified
  // and tells the former address, so its form heads the Contact tab.
  // ---------------------------------------------------------------------------
  /**
   * Draws a person's attributes as a typed field grid, one sub-tab per group
   * with its own Save, and the address form on the Contact tab.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param editor - `personEditor.editorFor()`'s answer, or null
   * @param gate - the gate state; `write` draws the forms
   * @param back - the list to return to after an action
   * @param state - a redraw: `draft` (the posted form) and `error`; null
   *   for none
   * @param groups - `personEditor.FIELD_GROUPS`, the sub-tabs in order
   * @param localized - the parsed `stsLocalizedClaims` document, or
   *   `{ unreadable: true }` when the attribute is not JSON; null when
   *   the person has none
   * @returns the section as HTML
   */
  static personFieldsSection(t, key, editor, gate, back, state, groups,
                             localized) {
    const heading = '<h2 id="person-fields">' +
      t.html('consoleUsers.personFieldsSection.heading') + '</h2>';
    if (!editor) {
      return kit.frame(heading +
        kit.note(t.html('consoleUsers.personFieldsSection.noEntry')));
    }
    const draft = state && state.draft ? state.draft : null;
    const values = {};
    editor.attributes.forEach(function (row) {
      values[row.name] = row.values.map(String);
    });
    if (draft) {
      const posted = kit.gridValuesFromDraft(draft);
      String(draft.present || '').split(/[\s,]+/).forEach(function (name) {
        if (name && Object.prototype.hasOwnProperty.call(values, name)) {
          values[name] = posted[name] || [];
        }
      });
    }
    const naming = editor.attributes.filter(function (row) {
      return !row.editable;
    });
    const gridRow = function (row) {
      return {
        attribute: row.name,
        // A policy reference (#1235) is one value from a closed set: a radio
        // per policy, the application grid's `enum`.
        type: row.choices ? 'enum' : row.multi ? 'array' : 'string',
        choices: row.choices,
        what: row.label + ' — ' + row.schema + '.' +
              (row.note
                ? t.text('consoleUsers.personFieldsSection.takes',
                         { note: row.note })
                : '') +
              (row.must ? t.text('consoleUsers.personFieldsSection.must')
                        : '') +
              // The realm's attribute policy (#396), where the schema did
              // not already say so.
              (row.required && !row.must
                ? t.text('consoleUsers.personFieldsSection.policyRequired')
                : '') +
              (row.multi ? ''
                         : t.text('consoleUsers.personFieldsSection.single')),
        example: row.example,
        forText: row.label +
          (row.must || row.required
            ? t.text('consoleUsers.personFieldsSection.required') : ''),
        families: [], everyFamily: true,
        // Shown by the sub-tab's simple view (#500); a field every person
        // must hold, by the schema or the realm's policy, is always shown.
        simple: !!row.simple || !!row.must || !!row.required
      };
    };
    const mailForm = gate.write
      ? '<h3 id="mail">' +
        t.html('consoleUsers.personFieldsSection.mailHeading') + '</h3>' +
        '<form method="post" action="/admin/users">' +
        '<input type="hidden" name="action" value="set-mail">' +
        '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
        '<input type="hidden" name="from" value="user">' +
        '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
        '<div class="formrow"><label for="personmail"' +
        kit.tip(t.text('consoleUsers.personFieldsSection.mailTip')) +
        '>' + t.html('consoleUsers.personFieldsSection.setAddressTo') +
        '</label><input type="email" id="personmail" ' +
        'name="mail" size="34" required value="' +
        kit.esc(String(editor.mail || '')) + '" placeholder="' +
        kit.esc(t.text('consoleUsers.personFieldsSection.mailHint')) + '"' +
        kit.tip(t.text('consoleUsers.personFieldsSection.mailAreaTip')) +
        '><button type="submit"' +
        kit.tip(t.text('consoleUsers.personFieldsSection.setMailTip')) +
        '>' + t.html('consoleUsers.emailFactorBlock.setAddress') +
        '</button>' +
        '<span class="sub">' +
        t.html('consoleUsers.personFieldsSection.verifiedNote') +
        '</span></div></form>'
      : '<h3 id="mail">' +
        t.html('consoleUsers.personFieldsSection.mailHeading') + '</h3>' +
        (editor.mail
          ? '<p><code>' + kit.esc(editor.mail) + '</code></p>'
          : kit.note(t.html('consoleUsers.mfaSection.none')));
    // Sign-in names (#644), on the same Contact sub-tab as the address.
    // The pending address is data, not a catalog parameter.
    const aliases = editor.pseudonyms || [];
    const aliasPending = editor.pseudonymPending || '';
    const aliasRows = aliases.map(function (name) {
      return '<tr><td><code>' + kit.esc(name) + '</code></td><td>' +
        (gate.write
          ? '<form method="post" action="/admin/users">' +
            '<input type="hidden" name="action" value="set-pseudonyms">' +
            '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
            '<input type="hidden" name="from" value="user">' +
            '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
            '<input type="hidden" name="remove" value="' + kit.esc(name) +
            '"><button type="submit">' +
            t.html('consoleUsers.personFieldsSection.pseudonymRemove') +
            '</button></form>'
          : '') + '</td></tr>';
    }).join('');
    const aliasCard = '<h3 id="pseudonyms">' +
      t.html('consoleUsers.personFieldsSection.pseudonymHeading') + '</h3>' +
      '<p class="sub">' +
      t.html('consoleUsers.personFieldsSection.pseudonymIntro') + '</p>' +
      (aliases.length
        ? '<table>' + aliasRows + '</table>'
        : '<p class="sub">' +
          t.html('consoleUsers.personFieldsSection.pseudonymNone') + '</p>') +
      (aliasPending
        ? '<p>' + t.html('consoleUsers.personFieldsSection.pseudonymPending') +
          ' <code>' + kit.esc(aliasPending) + '</code></p>' +
          (gate.write
            ? '<form method="post" action="/admin/users">' +
              '<input type="hidden" name="action" value="set-pseudonyms">' +
              '<input type="hidden" name="user" value="' + kit.esc(key) +
              '">' +
              '<input type="hidden" name="from" value="user">' +
              '<input type="hidden" name="back" value="' + kit.esc(back) +
              '">' +
              '<input type="hidden" name="cancelPending" value="true">' +
              '<p><button type="submit">' +
              t.html('consoleUsers.personFieldsSection.pseudonymCancel') +
              '</button></p></form>'
            : '')
        : '') +
      (gate.write
        ? '<form method="post" action="/admin/users">' +
          '<input type="hidden" name="action" value="set-pseudonyms">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          '<input type="hidden" name="from" value="user">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<div class="formrow"><label for="personpseudonym"' +
          kit.tip(t.text(
            'consoleUsers.personFieldsSection.pseudonymAddTip')) + '>' +
          t.html('consoleUsers.personFieldsSection.pseudonymAdd') +
          '</label><input type="text" id="personpseudonym" name="add" ' +
          'size="34" maxlength="254" required' +
          kit.tip(t.text(
            'consoleUsers.personFieldsSection.pseudonymAddTip')) + '>' +
          '<button type="submit">' +
          t.html('consoleUsers.personFieldsSection.pseudonymAdd') +
          '</button><span class="sub">' +
          t.html('consoleUsers.personFieldsSection.pseudonymCap') +
          '</span></div></form>'
        : '');
    const localeCard = UsersPage.localizedClaimsCard(t, key, gate, back,
                                                     localized);
    // EACH BLOCK A FRAME (`secframe`, rcbj 2026-11-16): the address, the
    // sign-in names, the claim languages and each group's form, as Key
    // pairs' blocks are.
    const contactHead = kit.frame(mailForm) + kit.frame(aliasCard) +
      kit.frame(localeCard);
    // The Policies tab (#1235) only where some kind a person selects has
    // declared its reference: an empty tab would offer nothing to set.
    const panels = groups.filter(function (group) {
      return group.id !== 'policies' || editor.attributes.some(function (row) {
        return row.editable && row.group === 'policies';
      });
    }).map(function (group) {
      const mine = editor.attributes.filter(function (row) {
        return row.editable && row.group === group.id;
      });
      const contact = group.id === 'contact' ? contactHead : '';
      if (!mine.length) {
        return { id: 'ufg-' + group.id, label: group.label, html: contact };
      }
      if (!gate.write) {
        return { id: 'ufg-' + group.id, label: group.label,
          html: contact + kit.frame('<table><tr><th>' +
            t.html('consoleGroups.attributeTable.thName') + '</th><th>' +
            t.html('consoleUsers.personFieldsSection.thWhat') + '</th>' +
            '<th>' + t.html('consoleGroups.attributeTable.thValues') +
            '</th></tr>' + mine.map(function (row) {
              return '<tr><td><code>' + kit.esc(row.name) + '</code></td>' +
                '<td>' + kit.esc(row.label) + '</td><td>' +
                (row.values.length
                  // MASKED WHERE THE REALM MASKS IT (ASVS 5.0.0 14.2.6).
                  ? WebMask.cell(row.name, row.values,
                      row.values.map(function (one) {
                        return '<code>' + kit.esc(one) + '</code>';
                      }).join('<br>'), { entry: editor.dn, t: t })
                  : '<span class="state-none">' +
                    t.html('consoleUsers.secondFactorCell.none') +
                    '</span>') + '</td></tr>';
            }).join('') + '</table>') };
      }
      // THE SUB-TAB'S TWO VIEWS (#500), the application page's: the
      // simplified one unless this is a redraw of this sub-tab's own form
      // posted from the advanced one.
      const rows = mine.map(gridRow);
      const views = kit.hasViews(rows);
      const advancedRows = rows.filter(function (row) {
        return !row.simple;
      });
      const viewSwitch = !views ? ''
        : kit.viewSwitch(group.label,
            !!draft && String(draft.group || '') === group.id &&
              String(draft.view || '') === 'advanced',
            advancedRows.length,
            advancedRows.filter(function (row) {
              return (values[row.attribute] || []).some(function (v) {
                return String(v).trim() !== '';
              });
            }).length, t);
      const cells = rows.map(function (row) {
        // `entry`: a masked field's Show is recorded against this person
        // (ASVS 5.0.0 14.2.6, `kit.fieldGridCell()`).
        return kit.fieldGridCell(row, values,
                                  { redraw: '/admin/users/edit',
                                    views: views, entry: editor.dn }, t);
      }).join('');
      return { id: 'ufg-' + group.id, label: group.label,
        html: contact + kit.frame(kit.note(kit.esc(group.what)) +
          '<form method="post" action="/admin/users/edit#ufg-' +
          kit.esc(group.id) + '" class="appgrid">' +
          '<input type="hidden" name="action" value="update-fields">' +
          '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
          '<input type="hidden" name="from" value="user">' +
          '<input type="hidden" name="group" value="' + kit.esc(group.id) +
          '">' +
          '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
          '<input type="hidden" name="present" value="' +
          kit.esc(mine.map(function (row) { return row.name; }).join(' ')) +
          '">' +
          // THE DEFAULT BUTTON, first in the form: Enter in a box presses
          // the first submit button, which would otherwise be a "+" or a bin.
          '<button type="submit" class="default-submit" tabindex="-1" ' +
          'aria-hidden="true">' + t.html('consoleUsers.mfaSection.save') +
          '</button>' + viewSwitch +
          '<div class="fg">' + cells + '</div>' +
          '<div class="formrow"><button type="submit"' +
          kit.tip(t.text('consoleUsers.personFieldsSection.saveTip')) + '>' +
          t.html('consoleUsers.personFieldsSection.saveGroup',
                 { group: group.label.toLowerCase() }) +
          '</button></div></form>') };
    });
    return kit.frame(heading +
      (state && state.error && state.error.length
        ? kit.flash('<div class="err"><strong>Not everything was saved.' +
            '</strong><ul>' + state.error.map(function (one) {
              return '<li>' + kit.esc(one) + '</li>';
            }).join('') + '</ul></div>')
        : '') +
      kit.note(t.html('consoleUsers.personFieldsSection.lead',
                      { dn: editor.dn })) +
      // The attributes not on the tabs are markup (each in its <code>), so
      // the sentence is messages around them.
      (naming.length
        ? kit.note(t.html('consoleUsers.personFieldsSection.notOnTabs') +
            ' ' + naming.map(function (row) {
              return t.html('consoleUsers.personFieldsSection.namesEntry',
                            { name: row.name });
            }).join('; ') +
            t.html('consoleUsers.personFieldsSection.namingRest'))
        : kit.note(t.html('consoleUsers.personFieldsSection.notOnTabs') +
            ' ' + t.html('consoleUsers.personFieldsSection.notOnTabsList') +
            '<a href="/admin/groups">' +
            t.html('consoleGroups.body.tileGroups') + '</a>).')) +
      (gate.write ? ''
        : kit.note(t.html('consoleUsers.personFieldsSection.needsWrite')))) +
      kit.subTabbedPanels(t.text('consoleUsers.personFieldsSection.heading'),
                          panels);
  }

  // -------------------------------------------------------------------------
  // CHANGE ONE ATTRIBUTE BY NAME (#228, 2026-09-26): the application page's
  // three forms, for a person. What may be changed, and every refusal, are
  // `ldap/person_editor.ts`'s; this draws its answer. The Set select offers
  // every attribute this entry lets be edited, Add to only the multi-valued
  // ones, and Remove from only those that hold a value — so a form cannot
  // offer what the action would refuse for the plainest reason. Since the
  // page became tabs (2026-10-01) the Attributes tab is the usual door and
  // these are on the Directory entry tab, folded, as the application page's
  // are; the address form moved to the Attributes tab's Contact group.
  // -------------------------------------------------------------------------
  /**
   * Draws the forms that set, add to and remove from one of a person's
   * editable attributes by name, from ldap/person_editor.ts's answer.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param editor - the person editor's answer, or null with no entry
   * @param gate - the gate state; `write` draws the forms
   * @param back - the list to return to after an action
   * @returns the section as HTML
   */
  static userAttributesSection(t, key, editor, gate, back) {
    const ENTRY_TIPS = entryTips(t);
    const heading = '<h2 id="attributes">' +
      t.html('consoleUsers.userAttributesSection.heading') + '</h2>';
    if (!editor) {
      return heading +
        kit.note(t.html('consoleUsers.userAttributesSection.noEntry'));
    }
    const usable = editor.attributes.filter(function (row) {
      return row.editable;
    });
    const option = function (row) {
      return '<option value="' + kit.esc(row.name) + '">' +
        kit.esc(row.name + ' — ' + row.label +
                 (row.values.length ? ' (' + row.values.length + ')' : '')) +
        '</option>';
    };
    // The label and the button were one string split at its first word
    // until #539; a translation has no such first word, so they are two.
    const form = function (action, label, button, rows, required,
                           placeholder) {
      const id = action.slice(0, action.indexOf('-'));
      return '<form method="post" action="/admin/users">' +
        '<input type="hidden" name="action" value="' + kit.esc(action) + '">' +
        '<input type="hidden" name="user" value="' + kit.esc(key) + '">' +
        '<input type="hidden" name="from" value="user">' +
        '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
        '<div class="formrow"><label for="' + id + 'personattr"' +
        kit.tip(ENTRY_TIPS[id].attribute) + '>' + label +
        '</label><select id="' + id + 'personattr" name="attribute"' +
        kit.tip(ENTRY_TIPS[id].attribute) + '>' +
        rows.map(option).join('') + '</select><label for="' + id +
        'personval"' + kit.tip(ENTRY_TIPS[id].value) + '>' +
        (id === 'set' ? t.html('consoleUsers.userAttributesSection.to')
                      : t.html('consoleUsers.userAttributesSection.theValue')) +
        '</label>' +
        '<input type="text" id="' + id + 'personval" name="value" size="34"' +
        (required ? ' required' : '') + kit.tip(ENTRY_TIPS[id].value) +
        ' placeholder="' + kit.esc(placeholder) + '"><button type="submit"' +
        kit.tip(ENTRY_TIPS[id].button) + '>' +
        button + '</button></div></form>';
    };
    const listing = '<details><summary>' +
      t.html('consoleUsers.userAttributesSection.listingSummary') +
      '</summary>' +
      '<table><tr><th>' + t.html('consoleGroups.attributeTable.thName') +
      '</th><th>' + t.html('consoleGroups.attributeTable.thValues') +
      '</th><th>' + t.html('consoleUsers.userAttributesSection.thSchema') +
      '</th>' +
      '<th>' + t.html('consoleUsers.userAttributesSection.thTakes') +
      '</th></tr>' +
      editor.attributes.map(function (row) {
        return '<tr><td><code>' + kit.esc(row.name) + '</code> ' +
          kit.esc(row.label) + '</td><td>' +
          (row.multi ? t.html('consoleUsers.userAttributesSection.several')
                     : t.html('consoleUsers.userAttributesSection.one')) +
          (row.must ? t.html('consoleUsers.userAttributesSection.required')
                    : '') +
          '</td><td>' + kit.esc(row.schema) +
          '</td><td>' + (row.editable
            ? kit.esc(row.note ||
                      t.text('consoleUsers.userAttributesSection.text'))
            : '<span class="state-none">' + kit.esc(row.why) + '</span>') +
          '</td></tr>';
      }).join('') + '</table>' +
      '<table><tr><th>' +
      t.html('consoleUsers.userAttributesSection.notOffered') + '</th><th>' +
      t.html('consoleUsers.userAttributesSection.why') + '</th></tr>' +
      editor.withheld.map(function (row) {
        return '<tr><td><code>' + kit.esc(row.name) + '</code> ' +
          kit.esc(row.label) + '</td><td>' + kit.esc(row.why) + '</td></tr>';
      }).join('') + '</table></details>';
    const explain = kit.note(
      t.html('consoleUsers.userAttributesSection.explain',
                                    { dn: editor.dn })) +
      kit.note(t.html('consoleUsers.userAttributesSection.willNotBefore') +
      '<a href="/admin/groups">' + t.html('consoleGroups.body.tileGroups') +
      '</a>' + t.html('consoleUsers.userAttributesSection.willNotAfter'));
    if (!gate.write) {
      return heading + explain +
        kit.note(t.html('consoleUsers.personFieldsSection.needsWrite')) +
        listing;
    }
    const multi = usable.filter(function (row) {
      return row.multi;
    });
    const held = usable.filter(function (row) {
      return row.values.length > 0;
    });
    return heading + explain +
      form('set-attribute', t.html('consoleUsers.userAttributesSection.set'),
           t.html('consoleUsers.userAttributesSection.setButton'), usable,
           false, t.text('consoleUsers.userAttributesSection.emptyClears')) +
      (multi.length
        ? form('add-attribute',
               t.html('consoleUsers.userAttributesSection.addTo'),
               t.html('consoleUsers.userAttributesSection.addButton'), multi,
               true, '')
        : '') +
      (held.length
        ? form('remove-attribute',
               t.html('consoleUsers.userAttributesSection.removeFrom'),
               t.html('consoleUsers.userAttributesSection.removeButton'),
               held, true, '')
        : '') +
      listing;
  }

  // THE ACCOUNT A PAGE IS ABOUT, WHATEVER IT IS CALLED (#3215). Sign-out,
  // disable and enable also take a principal from an administrator who types
  // one, and read a name spelt like a principal of this Kerberos realm as
  // that principal's person. This page holds one entry, so a name with an '@'
  // is sent as the entry's subject.
  /**
   * The name a person's page sends for the account it is about.
   *
   * @param key - the account's name
   * @param subject - the account's subject, where it has one
   * @returns the subject for a name with an '@', else the name
   */
  static exactName(key, subject?): string {
    return String(key).indexOf('@') > 0 && subject ? String(subject)
                                                   : String(key);
  }

  /**
   * Draws the controls over a person's password, passkeys, second factors,
   * account and delegation: reset, reset link, disable or require MFA,
   * disable or enable, and who may act for them.
   *
   * Every control is drawn for Admin Write only and posts to /admin/users.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param factors - the person's credential facts, or null with no store
   * @param gate - the gate state; `write` draws the forms
   * @param back - the list to return to after an action
   * @param delegation - who may act for them
   *   (`credentials.delegationFactsFor()`), or {}
   * @param subject - their subject, when the directory holds them
   * @returns the section as HTML
   */
  static userCredentialControlsSection(t, key, factors, gate, back,
                                       delegation, subject?) {
    const heading = '<h2 id="credential-controls">' +
      t.html('consoleUsers.controls.heading') + '</h2>';
    if (!factors) {
      return kit.frame(heading +
        kit.note(t.html('consoleUsers.controls.noStore')));
    }
    const requirement = factors.mfaRequirement ||
      { required: false, byUser: false, byRealm: false };
    const link = factors.passwordResetLink;
    // EVERY KEY THEY HOLD (#1135): both removals below take all of them,
    // so it is the keys held that decide what is offered, not the keys
    // counted by a use. `keys` is the detail's list; a caller without it
    // falls back to the larger use count, which is the same number
    // wherever either use is allowed.
    const keysHeld = Array.isArray(factors.keys) ? factors.keys.length
      : Math.max(factors.primaryKeys || 0, factors.mfaKeys || 0);
    // The keys are their way in: no password, and the realm lets a key sign
    // somebody in on its own — what STS-AUTHN-0161 refuses both removals.
    const keysAreWayIn = keysHeld > 0 && !factors.password &&
      factors.primaryKeys > 0;
    const holdsSecond = factors.totp || keysHeld > 0 ||
      !!(factors.backupCodes && factors.backupCodes.present);
    const state = '<table class="key"><tr><th>' +
      t.html('consoleUsers.mfaSection.thWhat') + '</th><th>' +
      t.html('consoleUsers.controls.thNow') +
      '</th></tr>' +
      '<tr><th>' + t.html('consoleUsers.userKerberosSection.account') +
      '</th><td>' + (factors.disabled
        ? '<strong class="state-expired">' +
          t.html('consoleUsers.userKerberosSection.disabled') + '</strong>' +
          t.html('consoleUsers.controls.everyDoor')
        : '<span class="state-valid">' +
          t.html('consoleUsers.controls.enabled') +
          '</span>') + '</td></tr>' +
      '<tr><th>' + t.html('consoleUsers.mfaSection.password') + '</th><td>' +
      (factors.password
        ? '<span class="state-valid">' + t.html('consoleUsers.mfaSection.set') +
          '</span>'
        : '<span class="state-none">' +
          t.html('consoleUsers.secondFactorCell.none') + '</span>') +
      (factors.passwordChangeRequired
        ? t.html('consoleUsers.controls.mustChange')
        : '') +
      '</td></tr><tr><th>' +
      t.html('consoleUsers.controls.resetLink') +
      '</th><td>' + (link
        ? (link.expired
            ? '<span class="state-expired">' +
              t.html('consoleUsers.controls.expired') +
              '</span>'
            : '<span class="state-valid">' +
              t.html('consoleUsers.controls.outstanding') +
              '</span>' +
              t.html('consoleUsers.controls.until',
                     { at: new Date(link.expires).toISOString() }))
        : '<span class="state-none">' +
          t.html('consoleUsers.secondFactorCell.none') + '</span>') +
      '</td></tr>' +
      '<tr><th>' +
      t.html('consoleUsers.controls.passwordless') +
      '</th><td>' + (factors.primaryKeys > 0
        ? '<span class="state-valid">' + kit.esc(String(factors.primaryKeys)) +
          '</span>' +
          t.html('consoleUsers.controls.passkeysCount')
        : '<span class="state-none">' +
          t.html('consoleUsers.secondFactorCell.none') + '</span>') +
      '</td></tr>' +
      '<tr><th>' +
      t.html('consoleUsers.controls.required') +
      '</th><td>' + (requirement.required
        ? '<strong>' + t.html('consoleUsers.mfaSection.yes') +
          '</strong> — ' + [requirement.byUser
            ? t.html('consoleUsers.controls.onAccount')
            : '', requirement.byRealm
            ? t.html('consoleUsers.controls.byRealm') +
              '<a href="/admin/policies#authn">' +
              t.html('consoleUsers.emailFactorBlock.authnPolicy') + '</a>)'
            : ''].filter(Boolean)
              .join(' ' +
                    t.html('consoleUsers.controls.and') +
                    ' ') +
          (factors.mfaRequired
            ? t.html('consoleUsers.controls.holdOne')
            : t.html('consoleUsers.controls.holdNone'))
        : '<span class="state-none">' + t.html('consoleUsers.mfaSection.no') +
          '</span>') + '</td></tr></table>';
    const signalsNote =
      kit.note(t.html('consoleUsers.controls.signals'));
    if (!gate.write) {
      return kit.frame(heading + state + signalsNote +
        kit.note(
          t.html('consoleUsers.controls.needsWrite')));
    }
    const named = UsersPage.exactName(key, subject);
    // `extra` is markup for the form's own fields (#146): the reset forms'
    // "compromised" box and the disable form's RISC reason — the console half
    // of what `/admin-api/users` takes, per rule 7.
    const form = function (action, label, title, danger, extra?) {
      return '<form method="post" action="/admin/users">' +
        '<input type="hidden" name="action" value="' + kit.esc(action) + '">' +
        '<input type="hidden" name="user" value="' +
        kit.esc(action === 'disable' || action === 'enable' ? named : key) +
        '">' +
        '<input type="hidden" name="from" value="user">' +
        '<input type="hidden" name="back" value="' + kit.esc(back) + '">' +
        (action === 'disable-mfa' || action === 'disable-primary-keys'
          ? UsersPage.evidenceField(t) : '') +
        (extra || '') +
        '<div class="formrow"><button' + (danger ? ' class="danger"' : '') +
        ' title="' + kit.esc(title) + '">' + label + '</button></div></form>';
    };
    const compromisedBox = '<div class="formrow"><label' +
      kit.tip(t.text(
        'consoleUsers.controls.compromisedTip')) +
      '><input ' +
      'type="checkbox" name="compromised" value="true"> ' +
      t.html('consoleUsers.controls.compromised') +
      '</label></div>';
    const reset = '<h3>' +
      t.html('consoleUsers.controls.resetHeading') +
      '</h3>' +
      kit.note(t.html('consoleUsers.controls.resetNote')) +
      kit.note(
        t.html('consoleUsers.controls.compromisedNote')) +
      form('reset-password',
           t.html('consoleUsers.controls.resetPassword'),
           t.text('consoleUsers.controls.resetTitle'),
           true, compromisedBox) +
      form('issue-password-reset',
           t.html('consoleUsers.controls.issueLink'),
           t.text('consoleUsers.controls.issueLinkTitle'),
           true, compromisedBox +
           kit.mailLinkBox(
             t.text('consoleUsers.controls.theLink'),
             undefined, t));
    const passkeys = '<h3>' +
      t.html('consoleUsers.controls.passwordlessHeading') +
      '</h3>' + (keysHeld > 0
      ? (!keysAreWayIn
          ? kit.note(t.html(
              'consoleUsers.controls.disableKeysNote',
              { count: String(keysHeld) })) +
            form('disable-primary-keys',
                 t.html('consoleUsers.controls.disableKeys'),
                 t.text(
                   'consoleUsers.controls.disableKeysTitle'),
                 true)
          : kit.warn(t.html(
              'consoleUsers.controls.noPassword')))
      : kit.note(t.html('consoleUsers.controls.noKeys')));
    const mfa = '<h3>' + t.html('consoleUsers.detail.tabFactors') + '</h3>' +
      (holdsSecond
      ? (keysAreWayIn
          ? kit.warn(t.html('consoleUsers.controls.noPasswordMfa'))
          : kit.note(t.html('consoleUsers.controls.disableMfaNote',
                            { required: requirement.required ? 'yes'
                                                             : 'no' })) +
            form('disable-mfa',
                 t.html('consoleUsers.controls.disableMfa'),
                 t.text('consoleUsers.controls.disableMfaTitle'),
                 true))
      : kit.note(t.html('consoleUsers.controls.noSecond'))) +
      (requirement.byUser
        ? kit.note(t.html('consoleUsers.controls.requiredOfThem')) +
          form('stop-requiring-mfa',
               t.html('consoleUsers.controls.stopRequiring'),
               t.text(
                 'consoleUsers.controls.stopRequiringTitle'),
               false)
        : kit.note(t.html('consoleUsers.controls.requireNote') +
                    (requirement.byRealm
                      ? t.html(
                          'consoleUsers.controls.realmRequires') +
                        '<a href="/admin/policies#authn">' +
                        t.html('consoleUsers.emailFactorBlock.authnPolicy') +
                        '</a>).'
                      : '')) +
          form('require-mfa',
               t.html('consoleUsers.controls.requireMfa'),
               t.text(
                 'consoleUsers.controls.requireMfaTitle'),
               false));
    // THE ACCOUNT ITSELF (2026-09-17, #36 follow-up): disable, which ends
    // everything the person holds, and enable. `common/account_state.ts`.
    const account = '<h3>' +
      t.html('consoleUsers.controls.accountHeading') +
      '</h3>' + (factors.disabled
      ? kit.note(t.html('consoleUsers.controls.enableNote')) +
        form('enable',
             t.html('consoleUsers.controls.enable'),
             t.text('consoleUsers.controls.enableTitle'),
             false)
      : kit.note(t.html('consoleUsers.controls.disableNote')) +
        form('disable',
             t.html('consoleUsers.controls.disable'),
             t.text('consoleUsers.controls.disableTitle'),
             true,
             '<div class="formrow"><label' +
             kit.tip(t.text(
               'consoleUsers.controls.reasonTip')) +
             '>' + t.html('consoleUsers.controls.reason') +
             ' <select name="riscReason"><option value="">' +
             t.html('consoleUsers.controls.noneGiven') +
             '</option><option value="hijacking">' +
             t.html('consoleUsers.controls.hijacking') +
             '</option><option value="bulk-account">' +
             t.html('consoleUsers.controls.bulk') +
             '</option>' +
             '</select></label></div>'));
    // WHO MAY ACT FOR THEM (#108, 2026-09-23): the person's half of the
    // WS-Trust and token-exchange delegation policy. POST
    // /admin-api/users/set-not-delegated and /set-may-act are the same acts.
    const facts = delegation || {};
    const delegationBlock = '<h3 id="delegation">' +
      t.html('consoleUsers.controls.delegationHeading') +
      '</h3>' +
      kit.note(t.html('consoleUsers.controls.delegationBefore') +
        '<a href="/admin/delegation#delegation-policy">' +
        t.html('consoleUsers.controls.thePolicy') + '</a>' +
        t.html('consoleUsers.controls.delegationAfter', {
          set: facts.notDelegated ? 'yes' : 'no',
          has: facts.mayAct ? 'yes' : 'no',
          mayAct: facts.mayAct || '' })) +
      form('set-not-delegated', facts.notDelegated
        ? t.html('consoleUsers.controls.allow')
        : t.html('consoleUsers.controls.never'),
           t.text('consoleUsers.controls.notDelegatedTitle'),
           !facts.notDelegated,
           '<input type="hidden" name="value" value="' +
           (facts.notDelegated ? 'false' : 'true') + '">') +
      form('set-may-act',
           t.html('consoleUsers.controls.setMayAct'),
           t.text('consoleUsers.controls.setMayActTitle'),
           false,
           '<div class="formrow"><label' +
           kit.tip(t.text(
             'consoleUsers.controls.delegateTip')) +
           '>' + t.html('consoleUsers.controls.delegateDn') +
           ' <input type="text" ' +
           'name="delegate" size="60" value="' +
           kit.esc(facts.mayAct || '') + '" placeholder="' +
           kit.esc(t.text(
             'consoleUsers.controls.delegateHint')) +
           '"></label></div>') +
      // AND AS WHAT (#186): the semantics this person allows, and their
      // default — facts the exchange policy reads for WS-Trust, the token
      // exchange and Kerberos alike. POST
      // /admin-api/users/set-delegation-semantics is the same act.
      form('set-delegation-semantics',
           t.html('consoleUsers.controls.setSemantics'),
           t.text(
             'consoleUsers.controls.setSemanticsTitle'),
           false,
           '<div class="formrow">' +
           [['delegation', t.text(
              'consoleUsers.controls.delegationTip')],
            ['impersonation', t.text(
              'consoleUsers.controls.impersonationTip')]]
             .map(function (pair) {
             const one = pair[0];
             return '<label' + kit.tip(pair[1]) + '><input ' +
               'type="checkbox" name="semantics" value="' +
               one + '"' + ((facts.semantics || []).indexOf(one) >= 0
                 ? ' checked' : '') + '> ' + one + '</label> ';
           }).join('') + '</div><div class="formrow"><label' +
           kit.tip(t.text(
             'consoleUsers.controls.defaultTip')) +
           '>' + t.html('consoleUsers.controls.default') +
           ' ' +
           '<select name="default">' +
           ['', 'delegation', 'impersonation'].map(function (one) {
             return '<option value="' + one + '"' +
               (String(facts.defaultSemantics || '') === one
                 ? ' selected' : '') + '>' +
               (one || t.html(
                 'consoleUsers.controls.noDefault')) +
               '</option>';
           }).join('') + '</select></label></div>');
    // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the tab is one
    // frame, and each control a frame inside it.
    return kit.frame(heading + state + signalsNote +
      [account, reset, passkeys, mfa, delegationBlock].map(kit.frame)
        .join(''));
  }

  /**
   * Draws a person's Service account tab (#221): whether they are one, its
   * owners, push destination and rotation, what the realm's policy lets it
   * do, and — for Admin Write — the form that sets, changes or clears it, and
   * rotates its password now.
   *
   * THE OWNERS ARE A TABLE AND A SEARCH (#600, rcbj: "a user has to enter the
   * entire DN of an owner. ... Replace the owner field with a search field and
   * a results pane that shows paginated results up to five visible at a time
   * ... a table of defined owners ... multiple owners"). It is the field
   * search's model (#459) in one form: the table is the list, each row a
   * hidden `owner`; Remove, Find, Previous, Next and Add post to the form's
   * own route, which the runtime answers in the browser and never sends
   * (`WebAnswers.SERVICE_ACCOUNT_PAGE`); and only the form's button at the
   * foot writes, `set-service-account` with the whole list. The search asks
   * the Users and Groups pages' lists (rule 7: no console-only data path),
   * FIND_PER_PAGE at a time.
   *
   * @param t - the page's translator
   * @param key - the person's key
   * @param account - `json.serviceAccount`, or null for an ordinary person
   * @param gate - the gate state; `write` draws the form
   * @param back - the list to return to after an action
   * @param rules - the page data's `serviceAccountRules`: `requiresOwner`,
   *   `maxOwners` and the person's own `dn`
   * @param pageState - the page's state: `serviceAccount`, the form as drawn
   *   last (`owners`, `labels`, `destination`, `secretName`, `find`,
   *   `error`), after a round trip
   * @returns the section as HTML
   */
  static serviceAccountSection(t, key, account, gate, back, rules?,
                               pageState?) {
    const heading = '<h2 id="service-account">' +
      t.html('consoleUsers.detail.tabService') + '</h2>';
    const lead = kit.note(
      t.html('consoleUsers.serviceAccountSection.leadBefore') +
      '<a href="/admin/policies#serviceAccount">' +
      t.html('consoleUsers.newUserBody.saPolicy') + '</a>' +
      t.html('consoleUsers.serviceAccountSection.leadAfter'));
    const held = rules || {};
    const savedOwners = (account && account.owners) || [];
    const ownerKind = function (kind) {
      return t.text('consoleUsers.serviceAccountSection.kind',
                    { kind: kind || 'unknown' });
    };
    const ownerList = savedOwners.length
      ? savedOwners.map(function (one) {
        return '<span title="' + kit.esc(one.dn) + '">' +
          kit.esc(one.name || one.dn) + '</span> (' +
          kit.esc(ownerKind(one.kind)) + ')';
      }).join(', ')
      : '<span class="state-none">' +
        t.html('consoleUsers.secondFactorCell.none') + '</span>';
    const state = account
      ? '<table class="key"><tr><th>' +
        t.html('consoleUsers.mfaSection.thWhat') + '</th><th>' +
        t.html('consoleUsers.controls.thNow') +
        '</th></tr>' +
        '<tr><th>' +
        t.html('consoleUsers.serviceAccountSection.ownersRow') +
        '</th><td>' + ownerList + '</td></tr>' +
        '<tr><th>' + t.html('consoleServiceAccounts.thDestination') +
        '</th><td>' + (account.destination
          ? t.html('consoleUsers.serviceAccountSection.destination', {
              destination: account.destination,
              secret: account.secretName || '' })
          : '<span class="state-none">' +
            t.html('consoleUsers.serviceAccountSection.neverRotated') +
            '</span>') + '</td></tr>' +
        '<tr><th>' + t.html('consoleServiceAccounts.thRotated') +
        '</th><td>' +
          kit.esc(account.rotatedAt || t.text('consoleUsers.body.never')) +
          (account.previousPasswordUntil
            ? t.html('consoleUsers.serviceAccountSection.previousUntil',
                     { at: account.previousPasswordUntil }) : '') +
          '</td></tr>' +
        '<tr><th>' + t.html('consoleUsers.serviceAccountSection.rotation') +
        '</th><td>' + (account.rotation.rotates
          ? t.html('consoleUsers.serviceAccountSection.on') +
            (account.rotation.nextDueAt
              ? t.html('consoleUsers.serviceAccountSection.nextDue',
                       { at: account.rotation.nextDueAt }) : '')
          : '<span class="state-none">' +
            t.html('consoleUsers.serviceAccountSection.off', {
              where: 'account' }) +
            '</span>') +
          (account.rotation.failures
            ? ' — <strong' + (account.rotation.alarm
                ? ' class="state-expired"' : '') + '>' +
              t.html('consoleUsers.serviceAccountSection.failures',
                     { count: String(account.rotation.failures) }) +
              '</strong>' +
              t.html('consoleUsers.serviceAccountSection.lastError',
                     { error: account.rotation.lastError || '' })
            : '') + '</td></tr>' +
        '<tr><th>' + t.html('consoleUsers.serviceAccountSection.policyLets') +
        '</th><td>' +
          (account.policy.exemptFromSecondFactor
            ? t.html('consoleUsers.serviceAccountSection.skipSecond')
            : t.html('consoleUsers.serviceAccountSection.meetSecond')) +
          (account.policy.allowBrowserSignIn
            ? t.html('consoleUsers.serviceAccountSection.browser')
            : t.html('consoleUsers.serviceAccountSection.noBrowser')) +
          t.html('consoleUsers.serviceAccountSection.use', {
            doors: account.policy.doors.join(', ') ||
              t.text('consoleUsers.serviceAccountSection.noDoor') }) +
        '</td></tr></table>'
      : kit.note(t.html('consoleUsers.serviceAccountSection.ordinary',
                        { key: key }));
    // CLOSED TO ITS OWNERS (#607): a service account's, under its owners —
    // `GroupsPage.ownerProtectionSection()`, the three other Owners tabs'.
    const protection = function (write) {
      return account ? GroupsPage.ownerProtectionSection(t, account.ownership, {
        route: '/admin/users/service-account', id: 'service-account-owners',
        kind: 'service-account', name: key, back: back, write: write,
        state: pageState }) : '';
    };
    // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the tab is one
    // frame, and each block in it — the owners, the search, the
    // destination, the owners' protection, the rotation — a frame inside it.
    if (!gate.write) {
      return kit.frame(heading + lead + state +
        kit.frame(protection(false)) +
        kit.note(t.html('consoleUsers.serviceAccountSection.needsWrite')));
    }
    // THE TAB AS DRAWN LAST, after a press — or what the account holds, on a
    // fresh page. TWO MODES (#602, rcbj: "The owners table should be
    // automatically saved after the user clicks add"; a destination picked
    // from the search is "automatically set and saved"): for a service
    // account every Add, Remove and Use WRITES at once, through its own
    // operation, and the table drawn is the account's; for an ordinary
    // person nothing exists to write to yet, so the table and the
    // destination are a draft the Make button writes in one act (#600).
    const draft = (pageState && pageState.serviceAccount) || null;
    const immediate = !!account;
    const owners: string[] = immediate || !draft
      ? savedOwners.map(function (one) {
        return one.dn;
      })
      : (draft.owners || []).slice();
    const labels = (draft && draft.labels) || {};
    const lower = function (dn) {
      return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',');
    };
    const savedByDn = {};
    savedOwners.forEach(function (one) {
      savedByDn[lower(one.dn)] = one;
    });
    // What a row says about an owner: what the account resolved it to, or
    // what the search said when it was added, or its DN's first value.
    const describe = function (dn) {
      const saved = savedByDn[lower(dn)];
      if (saved) {
        return { kind: saved.kind, name: saved.name || '' };
      }
      const seen = labels[dn];
      if (seen) {
        return { kind: seen.kind || '', name: seen.label || '' };
      }
      const rdn = String(dn).split(',')[0];
      const eq = rdn.indexOf('=');
      return { kind: '', name: eq > 0 ? rdn.slice(eq + 1) : rdn };
    };
    const route = '/admin/users/service-account';
    const button = function (name, value, label, tipText, cls?, off?,
                             goes?) {
      return '<button type="submit" class="secondary ' + (cls || '') +
        '" name="' + name + '" value="' + kit.esc(value) +
        '" formaction="' + kit.esc(goes || route + '#service-account-owners') +
        '" formnovalidate' + kit.tip(tipText) +
        (off ? ' disabled' : '') + '>' + kit.esc(label) + '</button>';
    };
    const hidden = function (name, value) {
      return '<input type="hidden" name="' + name + '" value="' +
        kit.esc(value) + '">';
    };
    const who = hidden('user', key) + hidden('from', 'user') +
      hidden('back', back);
    // What the last press said, beside the block it changed.
    const said = function (where) {
      if (!draft || (draft.at || 'owners') !== where) {
        return '';
      }
      // A refusal floats, as on every Directory → Users tab (#1066).
      return kit.refusalBanner(draft.error) +
        (draft.notice ? kit.note(kit.esc(draft.notice)) : '');
    };
    // A REMOVE: on a service account its own small form, written at once;
    // on the draft a round trip (`drop`) that writes nothing.
    const removeOf = function (dn, i, name) {
      const label = t.text('consoleUsers.serviceAccountSection.remove');
      if (!immediate) {
        return button('drop', 'owner.' + i, label,
                      t.text('consoleUsers.serviceAccountSection.removeTip',
                             { name: name }), 'danger');
      }
      return '<form method="post" class="inline" action="' +
        kit.esc(route + '#service-account-owners') + '">' +
        hidden('action', 'remove-service-account-owner') + who +
        hidden('owner', dn) +
        '<button type="submit" class="secondary danger"' +
        kit.tip(t.text('consoleUsers.serviceAccountSection.removeNowTip',
                       { name: name })) + '>' + kit.esc(label) +
        '</button></form>';
    };
    const table = owners.length
      ? '<table class="key sa-owners"><tr><th>' +
        t.html('consoleUsers.serviceAccountSection.thKind') + '</th><th>' +
        t.html('consoleUsers.serviceAccountSection.thName') + '</th><th>' +
        t.html('consoleUsers.serviceAccountSection.thDn') + '</th><th></th>' +
        '</tr>' + owners.map(function (dn, i) {
          const one = describe(dn);
          return '<tr><td' + (one.kind ? ''
            : kit.tip(t.text('consoleUsers.serviceAccountSection.notFoundTip'))
            ) + '>' + kit.esc(ownerKind(one.kind)) + '</td><td>' +
            kit.esc(one.name) + '</td><td>' + kit.shortened(dn, 60) +
            (immediate ? '' : hidden('owner', dn)) + '</td><td>' +
            removeOf(dn, i, one.name || dn) + '</td></tr>';
        }).join('') + '</table>'
      : '<p class="state-none">' +
        t.html('consoleUsers.serviceAccountSection.noOwners') + '</p>';
    const changed = !immediate && !!draft &&
      (owners.length !== savedOwners.length ||
       owners.some(function (dn, i) {
         return lower(dn) !== lower(savedOwners[i] && savedOwners[i].dn);
       }));
    const ownersLead = kit.note(
      (immediate
        ? t.html('consoleUsers.serviceAccountSection.ownersLeadImmediate')
        : t.html('consoleUsers.serviceAccountSection.ownersLead')) +
      (held.requiresOwner
        ? ' ' + t.html('consoleUsers.serviceAccountSection.ownersRequired')
        : '') + ' ' +
      t.html('consoleUsers.serviceAccountSection.ownersMax',
             { max: String(held.maxOwners || 25) }));
    const ownersBlock = kit.frame('<h3 id="service-account-owners">' +
      t.html('consoleUsers.serviceAccountSection.ownersHeading') + '</h3>' +
      ownersLead + said('owners') + table +
      (changed
        ? '<p class="sub"><strong>' +
          t.html('consoleUsers.serviceAccountSection.unsaved') +
          '</strong></p>' : ''));
    // THE PAGER under a search's results, Previous and Next round trips.
    const pager = function (attribute, found, goes) {
      return found.failed || (found.pages || 1) <= 1 ? ''
        : '<div class="fg-pager">' +
          button('fgsearch', attribute + '|' + (found.page - 1),
                 t.text('consoleKit.find.previous'),
                 t.text('consoleKit.find.previous.tip',
                        { n: kit.FIND_PER_PAGE }),
                 'fg-prev', found.page <= 1, goes) +
          '<span class="fg-pageof">' + t.html('consoleKit.find.pageOf', {
            page: found.page, pages: found.pages,
            matched: found.matched }) + '</span>' +
          button('fgsearch', attribute + '|' + (found.page + 1),
                 t.text('consoleKit.find.next'),
                 t.text('consoleKit.find.next.tip',
                        { n: kit.FIND_PER_PAGE }),
                 'fg-next', found.page >= found.pages, goes) + '</div>';
    };
    // A FAILED SEARCH, and failures stay English (#539).
    const failedSearch = '<span class="state-none">The search could not ' +
      'be run: /admin-api did not answer it.</span>';
    // THE OWNER SEARCH (#600): people or groups, FIND_PER_PAGE to a page,
    // each result with an Add — or why it has none: already an owner, this
    // account itself, or an identity with no entry to name. On a service
    // account the Add is `add-service-account-owner`, written at once (its
    // `formaction` names the action and the pressed button's value is the
    // `owner`); on the draft it is `fgadd`, which only fills the table.
    const found = (draft && draft.find) || null;
    const which = found && found.which === 'groups' ? 'groups' : 'people';
    const kindRadio = function (value, label, tipText) {
      return '<label class="fg-radio"' + kit.tip(tipText) + '>' +
        '<input type="radio" name="fgkind.owners" value="' + value + '"' +
        (which === value ? ' checked' : '') + '>' + kit.esc(label) +
        '</label>';
    };
    const placeholder = t.text(
      'consoleUsers.serviceAccountSection.findPlaceholder');
    const ownerSet = {};
    owners.forEach(function (dn) {
      ownerSet[lower(dn)] = true;
    });
    const full = owners.length >= (held.maxOwners || 25);
    const pick = function (one) {
      if (!one.value) {
        return '<span class="state-none"' +
          kit.tip(t.text('consoleKit.find.noEntry.tip')) + '>' +
          t.html('consoleKit.find.noEntry') + '</span>';
      }
      if (ownerSet[lower(one.value)]) {
        return '<span class="state-none"' +
          kit.tip(t.text('consoleUsers.serviceAccountSection.isOwnerTip')) +
          '>' + t.html('consoleUsers.serviceAccountSection.isOwner') +
          '</span>';
      }
      if (held.dn && lower(one.value) === lower(held.dn)) {
        return '<span class="state-none"' +
          kit.tip(t.text('consoleUsers.serviceAccountSection.itselfTip')) +
          '>' + t.html('consoleUsers.serviceAccountSection.itself') +
          '</span>';
      }
      return immediate
        ? button('owner', one.value, t.text('consoleKit.find.add'),
                 t.text('consoleUsers.serviceAccountSection.addNowTip',
                        { value: one.value }), 'fg-add', full,
                 route + '?action=add-service-account-owner' +
                 '#service-account-owners')
        : button('fgadd', 'owners|' + one.value,
                 t.text('consoleKit.find.add'),
                 t.text('consoleUsers.serviceAccountSection.addTip',
                        { value: one.value }), 'fg-add', full);
    };
    const results = !found ? ''
      : '<div class="fg-found" aria-live="polite">' +
        hidden('fgpage.owners', String(found.page || 1)) +
        (found.failed ? failedSearch
          : !found.rows.length
            ? '<span class="state-none fg-none">' + (found.query
              ? t.html('consoleKit.find.noMatches', { query: found.query })
              : t.html('consoleUsers.serviceAccountSection.findHint',
                       { which: which })) + '</span>'
            : found.rows.map(function (one) {
              return '<div class="fg-hit"><span class="fg-hit-name">' +
                '<span class="fg-hit-kind">' +
                kit.esc(ownerKind(one.kind)) + '</span> ' +
                kit.esc(one.label) +
                (one.value ? ' ' + kit.shortened(one.value, 60) : '') +
                '</span>' + pick(one) + '</div>';
            }).join('')) +
        pager('owners', found, '') + '</div>';
    const search = kit.frame('<h3 id="service-account-find">' +
      t.html('consoleUsers.serviceAccountSection.findHeading') + '</h3>' +
      '<div class="sa-find">' +
      '<div class="fg-bool fg-kinds" role="radiogroup" aria-label="' +
      kit.esc(t.text('consoleUsers.serviceAccountSection.findWhat')) + '">' +
      kindRadio('people', t.text('consoleKit.find.people'),
                t.text('consoleUsers.serviceAccountSection.peopleTip')) +
      kindRadio('groups', t.text('consoleUsers.serviceAccountSection.groups'),
                t.text('consoleUsers.serviceAccountSection.groupsTip')) +
      '</div><div class="fg-item fg-findrow"><input type="search" ' +
      'id="fgq-owners" name="fgfind.owners" data-fg-find="owners" value="' +
      kit.esc(found ? found.query : '') + '" placeholder="' +
      kit.esc(placeholder) + '" aria-label="' + kit.esc(placeholder) + '"' +
      kit.tip(t.text('consoleUsers.serviceAccountSection.findTip',
                     { n: kit.FIND_PER_PAGE })) + '>' +
      button('fgsearch', 'owners', t.text('consoleKit.find.find'),
             t.text('consoleUsers.serviceAccountSection.findTip',
                    { n: kit.FIND_PER_PAGE }), 'fg-findbtn') +
      '</div>' + results + '</div>');
    // THE PUSH DESTINATION (#602): found among the realm's secret
    // destinations and nothing else (GET /admin-api/secret-destinations),
    // FIND_PER_PAGE to a page. On a service account a result's Use is
    // `set-service-account-destination` with the secret name in the box,
    // written at once; on the draft it is `fgadd`, which only chooses it.
    const destination = immediate
      ? (account.destination || '')
      : String((draft && draft.destination) || '');
    const secretName = immediate
      ? (draft && draft.at === 'destination' && draft.error &&
         draft.error.length ? draft.secretName : account.secretName) || ''
      : String((draft && draft.secretName) || '');
    const destGoes = route + '#service-account-destination';
    const destFound = (draft && draft.destFind) || null;
    const destName = function (dn) {
      const shown = destFound && (destFound.rows || []).filter(function (one) {
        return lower(one.value) === lower(dn);
      })[0];
      if (shown) {
        return shown.label;
      }
      if (draft && draft.destinationLabel &&
          lower(draft.destination) === lower(dn)) {
        return draft.destinationLabel;
      }
      const rdn = String(dn).split(',')[0];
      const eq = rdn.indexOf('=');
      return eq > 0 ? rdn.slice(eq + 1) : rdn;
    };
    const destUse = function (one) {
      if (destination && lower(one.value) === lower(destination)) {
        return '<span class="state-none"' +
          kit.tip(t.text('consoleUsers.serviceAccountSection.destInUseTip')) +
          '>' + t.html('consoleUsers.serviceAccountSection.destInUse') +
          '</span>';
      }
      const label = t.text('consoleUsers.serviceAccountSection.destUse');
      return immediate
        ? button('destination', one.value, label,
                 t.text('consoleUsers.serviceAccountSection.destUseNowTip',
                        { name: one.label }), 'fg-add', !one.value,
                 route + '?action=set-service-account-destination' +
                 '#service-account-destination')
        : button('fgadd', 'destinations|' + one.value, label,
                 t.text('consoleUsers.serviceAccountSection.destUseTip',
                        { name: one.label }), 'fg-add', !one.value,
                 destGoes);
    };
    const destResults = !destFound ? ''
      : '<div class="fg-found" aria-live="polite">' +
        hidden('fgpage.destinations', String(destFound.page || 1)) +
        (destFound.failed ? failedSearch
          : !destFound.rows.length
            ? '<span class="state-none fg-none">' + (destFound.query
              ? t.html('consoleKit.find.noMatches',
                       { query: destFound.query })
              : t.html('consoleUsers.serviceAccountSection.destNone')) +
              '</span>'
            : destFound.rows.map(function (one) {
              return '<div class="fg-hit"><span class="fg-hit-name">' +
                '<span class="fg-hit-kind">' + kit.esc(one.provider) +
                '</span> ' + kit.esc(one.label) + ' ' +
                kit.shortened(one.value, 60) +
                (one.usable ? '' : ' <span class="state-expired"' +
                  kit.tip(one.problems.join(' ')) + '>' +
                  t.html('consoleUsers.serviceAccountSection.destUnusable') +
                  '</span>') +
                '</span>' + destUse(one) + '</div>';
            }).join('')) +
        pager('destinations', destFound, destGoes) + '</div>';
    const destPlaceholder = t.text(
      'consoleUsers.serviceAccountSection.destFindPlaceholder');
    const destSearch = '<div class="sa-find">' +
      '<div class="fg-item fg-findrow"><input type="search" ' +
      'id="fgq-destinations" name="fgfind.destinations" ' +
      'data-fg-find="destinations" value="' +
      kit.esc(destFound ? destFound.query : '') + '" placeholder="' +
      kit.esc(destPlaceholder) + '" aria-label="' + kit.esc(destPlaceholder) +
      '"' + kit.tip(t.text('consoleUsers.serviceAccountSection.destFindTip',
                           { n: kit.FIND_PER_PAGE })) + '>' +
      button('fgsearch', 'destinations', t.text('consoleKit.find.find'),
             t.text('consoleUsers.serviceAccountSection.destFindTip',
                    { n: kit.FIND_PER_PAGE }), 'fg-findbtn', false,
             destGoes) +
      '</div>' + destResults + '</div>';
    const current = '<div class="formrow">' +
      t.html('consoleUsers.serviceAccountSection.destCurrent') + ' ' +
      (destination
        ? '<strong>' + kit.esc(destName(destination)) + '</strong> ' +
          kit.shortened(destination, 60)
        : '<span class="state-none">' +
          t.html('consoleUsers.serviceAccountSection.neverRotated') +
          '</span>') + '</div>';
    const secretBox = '<div class="formrow"><label' +
      kit.tip(t.text('consoleUsers.serviceAccountSection.secretTip')) + '>' +
      t.html('consoleUsers.serviceAccountSection.secretName') +
      ' <input type="text" name="secretName" size="60" value="' +
      kit.esc(secretName) + '" placeholder="iya/svc-backup"></label></div>';
    const destHeading = '<h3 id="service-account-destination">' +
      t.html('consoleUsers.serviceAccountSection.destinationHeading') +
      '</h3>';
    // ON A SERVICE ACCOUNT, ITS OWN FORM: Enter in the secret box saves the
    // name against the destination in force (the hidden default button
    // first), Enter in the search box is a Find, and a result's Use saves
    // that destination with the name in the box — both or neither.
    const destForm = !immediate ? ''
      : kit.frame(destHeading +
        kit.note(t.html('consoleUsers.serviceAccountSection.destLead')) +
        said('destination') +
        '<form method="post" action="' + kit.esc(destGoes) +
        '" class="sa-form">' +
        hidden('action', 'set-service-account-destination') + who +
        hidden('destination', destination) +
        (destination
          ? '<button type="submit" class="default-submit" tabindex="-1" ' +
            'aria-hidden="true">' +
            t.html('consoleUsers.serviceAccountSection.saveSecretName') +
            '</button>'
          : '<button type="submit" class="default-submit" tabindex="-1" ' +
            'aria-hidden="true" name="fgsearch" value="destinations" ' +
            'formaction="' + kit.esc(destGoes) + '">' +
            kit.esc(t.text('consoleKit.find.find')) + '</button>') +
        current + secretBox +
        (destination
          ? '<div class="formrow"><button type="submit"' +
            kit.tip(t.text(
              'consoleUsers.serviceAccountSection.saveSecretNameTip')) +
            '>' + t.html('consoleUsers.serviceAccountSection.saveSecretName') +
            '</button></div>'
          : '') +
        destSearch + '</form>' +
        (destination
          ? '<form method="post" action="' + kit.esc(destGoes) + '">' +
            hidden('action', 'set-service-account-destination') + who +
            hidden('destination', '') + hidden('secretName', '') +
            '<div class="formrow"><button type="submit" ' +
            'class="secondary danger"' +
            kit.tip(t.text(
              'consoleUsers.serviceAccountSection.clearDestinationTip')) +
            '>' +
            t.html('consoleUsers.serviceAccountSection.clearDestination') +
            '</button></div></form>'
          : ''));
    // ON AN ORDINARY PERSON, ONE FORM (#600): the owners, the searches and
    // the destination, and the button at its foot that writes them. Its own
    // route (`route`) is what the runtime answers a Remove, a search or a
    // Use on; the Make resolves through that route's `mirrors` to
    // `set-service-account`, which takes the hidden `owner` rows as
    // `owners` — the empty `owners` first is what makes an empty table a
    // list of none rather than an absent member.
    const makeLabel = t.html('consoleUsers.serviceAccountSection.make');
    const make = immediate ? ''
      : '<form method="post" action="' +
        kit.esc(route + '#service-account') + '" class="sa-form">' +
        hidden('action', 'set-service-account') + who +
        hidden('serviceAccount', 'true') + hidden('owners', '') +
        // THE DEFAULT BUTTON, first in the form: Enter in a box presses the
        // first submit button, which would otherwise be a Remove. Enter in
        // a search box is a Find (the runtime reads `data-fg-find`).
        '<button type="submit" class="default-submit" tabindex="-1" ' +
        'aria-hidden="true">' + makeLabel + '</button>' +
        ownersBlock + search + kit.frame(destHeading +
        kit.note(t.html('consoleUsers.serviceAccountSection.destLeadDraft')) +
        hidden('destination', destination) + current + secretBox +
        destSearch) +
        // IT CANNOT BE UNDONE (rcbj, 2026-11-15), said where the button is
        // and held by a REQUIRED checkbox: the browser refuses the Make (and
        // the Enter that presses the default button) until it is ticked,
        // with no script of this page's own — `script-src 'self'` allows
        // none inline. Every other button here is `formnovalidate`, so a
        // Remove, a search or a Use is never stopped by it. The box has no
        // name: it is the reader's confirmation, not a member of the
        // request, and `/admin-api` asks for none.
        // The amber box UNFOLDED (`kit.warn()` folds anything longer than
        // a line): the whole warning is the point.
        '<div class="warn" id="service-account-warning">' +
        t.html('consoleUsers.serviceAccountSection.irreversibleWarning',
               { key: key }) + '</div>' +
        '<div class="formrow"><label><input type="checkbox" ' +
        'id="service-account-irreversible" required> ' +
        t.html('consoleUsers.serviceAccountSection.irreversibleConfirm',
               { key: key }) + '</label></div>' +
        '<div class="formrow"><button title="' +
        kit.esc(t.text('consoleUsers.serviceAccountSection.saveTitle')) +
        '">' + makeLabel + '</button></div></form>' +
        kit.note(t.html('consoleUsers.serviceAccountSection.endsSessions'));
    // ON A SERVICE ACCOUNT the owner search is a form of its own: an Add
    // writes, and nothing else in it does.
    const ownersForm = !immediate ? ''
      : ownersBlock +
        '<form method="post" action="' +
        kit.esc(route + '#service-account-owners') + '" class="sa-form">' +
        hidden('action', 'add-service-account-owner') + who +
        '<button type="submit" class="default-submit" tabindex="-1" ' +
        'aria-hidden="true" name="fgsearch" value="owners" formaction="' +
        kit.esc(route + '#service-account-owners') + '">' +
        kit.esc(t.text('consoleKit.find.find')) + '</button>' +
        search + '</form>';
    const set = immediate ? ownersForm + destForm : make;
    const form = function (action, label, title, extra, danger?) {
      return '<form method="post" action="/admin/users">' +
        hidden('action', action) + who + extra +
        '<div class="formrow"><button' + (danger ? ' class="danger"' : '') +
        ' title="' + kit.esc(title) + '">' + label + '</button></div></form>';
    };
    const rotate = account && account.destination
      ? '<h3>' + t.html('consoleUsers.serviceAccountSection.rotateHeading') +
        '</h3>' +
        kit.note(t.html('consoleUsers.serviceAccountSection.rotateNote')) +
        form('rotate-password',
             t.html('consoleUsers.serviceAccountSection.rotateNow'),
             t.text('consoleUsers.serviceAccountSection.rotateTitle'), '')
      : '';
    // NO WAY BACK (rcbj, 2026-11-15): a service account is never made an
    // ordinary person again, so the button that did it is gone and the tab
    // says why in its place. Deleting the entry is the only end.
    // Unfolded, as the Make's warning is (`kit.note()` folds past a line).
    const permanent = account
      ? '<div class="warn" id="service-account-permanent">' +
        t.html('consoleUsers.serviceAccountSection.permanentNote') + '</div>'
      : '';
    return kit.frame(heading + lead + state + set +
      kit.frame(protection(true)) + kit.frame(rotate) + permanent);
  }

  // Not a 404: this service has simply never seen the name, or has forgotten
  // it to the cap since the link was drawn. Both are answers rather than
  // errors, and a 404 here would send a test looking for a routing problem.
  /**
   * Draws `/admin/users?user=` for a name nothing here knows.
   *
   * @param ctx - the render context (`WebKit.context()`)
   * @param json - the answer: `user`, `known: false` and `registryKeeps`
   * @returns the body as HTML
   */
  static unknown(ctx, json) {
    const t = kitEscaping(ctx.t);
    // FRAMED AS KEY PAIRS IS (`secframe`, rcbj 2026-11-16): the page has no
    // heading, so its two notes are one frame.
    return kit.frame(kit.note(t.html('consoleUsers.unknown.note', {
      user: json.user, keeps: json.registryKeeps })) +
      // The same href the trail's section crumb carries, so the two ways
      // back off this page cannot land in different places.
      kit.note('<a href="' +
      kit.esc('/admin/users' +
              kit.queryWith(kit.listViewOf('/admin/users', ctx.query), {})) +
      '">' + t.html('consoleUsers.unknown.back') + '</a>.'));
  }
}

export = UsersPage;
