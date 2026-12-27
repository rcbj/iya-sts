// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: signal_response.js
//
// ===========================================================================
// THIS SERVICE'S OWN SURFACES ACTING ON THE SIGNALS THEY RECEIVE (#62,
// 2026-09-22; rcbj: "surfaces act on signals"). The console and the portal
// are registered receivers of this service's own transmitter
// (`ssf/ssf_receivers.ts`); until now they only recorded what arrived.
//
//   A. THE POLICY: the built-in `signal-response` has its two rules, and
//      both shapes survive the XML and ALFA round trips.
//   B. ITS DECISIONS (`xacml/xacml_signal_pep.ts`): session-revoked,
//      credential-change and RISC account-disabled end the receiving
//      surface's sessions; a risk-level-change does at HIGH and not at LOW;
//      session-established and token-claims-change do not.
//   C. THE RECEIVER, with a real signed SET through `accept()`: development
//      observes and ends nothing; `ssf.actOnSignalsInDevelopment` on, the
//      console's own session for the person named is ended — once; an event
//      about somebody else ends nothing; an UNVERIFIED SET is acted on in no
//      way (#117's rule), even while it is accepted; an event the policy does
//      not permit ends nothing.
//   D. A DISABLED POLICY decides nothing, and nothing is ended.
//   G. WHAT A STATIC SURFACE HOLDS (#1042): a signal revokes the tokens the
//      receiving surface's own client holds for the person — the console's,
//      the portal's, the reports application's — narrowed to a named
//      session and never a token issued after the event; and the reports
//      application is a receiver of its own, its inbox narrowed per person.
//   H. A RISC EVENT REPORTING THE PERSON'S OWN ACT (2026-11-03): a
//      credential-compromise the account holder's keyCompromise revoke sent,
//      emitted through the transmitter, revokes no portal token (its txn is
//      on the account's RISC row); an administrator's, a detector's and a
//      txn the row does not name still do.
//   F. PRODUCT MODE REFUSES AN UNVERIFIED SET (#117) at the console's
//      receiver, whatever ssf.receiveRequireSignature says; and there is no
//      /ssf/receive in either mode (#593 deleted it; Express's own 404).
//
// In a child process, because it loads the whole protocol stack.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'signal_response',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.SR_ROOT;
  const OUT = process.env.SR_OUT;
  const fs = require('fs');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const authn = require(ROOT + '/authn/authn');
    const receivers = require(ROOT + '/ssf/ssf_receivers');
    const events = require(ROOT + '/ssf/ssf_events');
    const templates = require(ROOT + '/xacml/xacml_templates');
    const xacmlXml = require(ROOT + '/xacml/xacml_xml');
    const alfa = require(ROOT + '/xacml/xacml_alfa');
    const xacmlStore = require(ROOT + '/xacml/xacml_store');
    const pep = require(ROOT + '/xacml/xacml_signal_pep');

    // --- A. the policy ------------------------------------------------------
    const plain = templates.build('signal-response', {},
                                  { name: 'signal-response' });
    const slugs = (plain.policy ? plain.policy.rules : []).map(function (r) {
      return r.id.split(':rule:')[1];
    }).join(',');
    note(slugs === 'end-sessions,end-sessions-on-risk,' +
                   'partner-end-sessions,partner-block,partner-unblock,' +
                   'partner-revoke-grants,' +
                   'signals-only-enable,device-compliance,suspend-agent,' +
                   'score-agent',
         'A1. the built-in policy ends sessions on the listed events and on ' +
         'a risk-level-change to HIGH; a sign-in partner\'s (#373) end the ' +
         'sessions it started, block and unblock its sign-ins and revoke ' +
         'the person\'s grants and tokens (#432); a ' +
         'signals-only partner\'s (#374) only lift its own lock; and a ' +
         'device\'s compliance is set, a compromised AI agent suspended and ' +
         'an agent\'s risk scored (#3028) — the global sign-out and the ' +
         'account lock are permitted by no rule', slugs);
    let roundTrips = '';
    try {
      xacmlXml.parsePolicy(xacmlXml.writePolicy(plain.policy));
      alfa.parse(alfa.write(plain.policy));
    } catch (e) {
      roundTrips = e.message;
    }
    note(!roundTrips, 'A2. it survives the XML and ALFA round trips',
         roundTrips);

    // --- B. its decisions --------------------------------------------------
    const ends = function (event, family, level) {
      return pep.decide({ event: event, family: family,
                          surface: 'admin-console', level: level || '' })
        .reactions.indexOf('signal-end-sessions') >= 0;
    };
    note(ends('session-revoked', 'caep') &&
         ends('credential-change', 'caep') &&
         ends('account-disabled', 'risc'),
         'B1. session-revoked, credential-change and account-disabled end ' +
         'the receiving surface\'s sessions');
    note(ends('risk-level-change', 'caep', 'HIGH') &&
         !ends('risk-level-change', 'caep', 'LOW') &&
         !ends('risk-level-change', 'caep', ''),
         'B2. a risk-level-change does at HIGH, and not at LOW or with none');
    note(!ends('session-established', 'caep') &&
         !ends('token-claims-change', 'caep'),
         'B3. session-established and token-claims-change end nothing');

    // --- C. the receiver ----------------------------------------------------
    receivers.seedStreams();
    const record = receivers.streamFor('admin-console');
    note(!!record, 'C0. the console has its stream',
         JSON.stringify(receivers.status ? receivers.status() : null));
    ldap.createUser('sr-erin', { invent: false });
    ldap.createUser('sr-frank', { invent: false });
    const erin = String(helpers.subjectForName('sr-erin'));
    const frank = String(helpers.subjectForName('sr-frank'));
    const consoleSession = function (username) {
      const res = { headers: {}, setHeader: function (k, v) {
        this.headers[k] = v;
      } };
      return authn.startRelyingPartySession({ res: res, username: username,
        claims: { sub: String(helpers.subjectForName(username)),
                  preferred_username: username },
        surface: 'admin', label: 'Admin console',
        clientId: 'sts-admin-console', cookie: 'sts_admin' });
    };
    const push = function (short, subjectSub, payload, tamper) {
      const prefix = /^account-|^sessions-revoked|^credential-compromise/
        .test(short) ? events.RISC_PREFIX : events.CAEP_PREFIX;
      const claims = events.buildSet({ uri: prefix + short,
        issuer: record.iss, audience: 'sts-admin-console',
        subject: { format: 'iss_sub', iss: record.iss, sub: subjectSub },
        payload: Object.assign({ event_timestamp:
          Math.floor(Date.now() / 1000) }, payload || {}) });
      let token = events.signSetSync(claims);
      if (tamper) {
        token = token.slice(0, -4) + (token.slice(-4) === 'AAAA' ? 'BBBB'
                                                                  : 'AAAA');
      }
      // Taken as the console's poll takes one (#771): the seeded stream is a
      // poll stream, and `acceptPolled()` is the push's checks without the
      // push.
      return receivers.acceptPolled('admin-console', token);
    };
    const endedOf = function (answer) {
      return ((answer.entry && answer.entry.reactions) || [])
        .reduce(function (n, r) {
          return n + (Number(r.ended) || 0);
        }, 0);
    };

    consoleSession('sr-erin');
    const observed = await push('session-revoked', erin);
    note(observed.status === HttpStatus.ACCEPTED && observed.entry.verified &&
         observed.entry.reactions.length === 1 &&
         observed.entry.reactions[0].observed === true &&
         endedOf(observed) === 0,
         'C1. in development a verified session-revoked is recorded with ' +
         'what the policy permitted, and ends nothing',
         JSON.stringify(observed.entry && observed.entry.reactions));
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    const taken = await push('session-revoked', erin);
    const again = await push('session-revoked', erin);
    note(endedOf(taken) === 1 && endedOf(again) === 0,
         'C2. with ssf.actOnSignalsInDevelopment on, the console\'s own ' +
         'session for the person named is ended — once',
         JSON.stringify([taken.entry.reactions, again.entry.reactions]));
    consoleSession('sr-erin');
    const other = await push('credential-change', frank);
    note(endedOf(other) === 0 && other.entry.reactions.length === 1,
         'C3. an event about somebody else ends nothing of theirs',
         JSON.stringify(other.entry.reactions));
    const forged = await push('session-revoked', erin, {}, true);
    note(forged.status === HttpStatus.ACCEPTED && forged.entry
      .verified === false &&
         forged.entry.reactions.length === 0,
         'C4. an UNVERIFIED SET is accepted and recorded (the setting says ' +
         'so) and acted on in no way (#117)',
         JSON.stringify({ status: forged.status,
                          verified: forged.entry.verified,
                          reactions: forged.entry.reactions }));
    const claimsChange = await push('token-claims-change', erin,
                              { claims: { role: 'x' } });
    note(claimsChange.entry.reactions.length === 0,
         'C5. an event the policy does not permit ends nothing',
         JSON.stringify(claimsChange.entry.reactions));
    const high = await push('risk-level-change', erin, {
      current_level: 'HIGH', previous_level: 'LOW', principal: 'USER' });
    note(endedOf(high) === 1,
         'C6. a risk-level-change to HIGH ends the person\'s console session ' +
         '(the one C3 left standing)', JSON.stringify(high.entry.reactions));

    // --- E. what the event says narrows what it ends (2026-09-23) ----------
    // A console session DERIVED from a named sign-on session, and one that is
    // not; a session-revoked naming that sign-on session ends the first only.
    const derived = function (username, parent) {
      const res = { headers: {}, setHeader: function (k, v) {
        this.headers[k] = v;
      } };
      return authn.startRelyingPartySession({ res: res, username: username,
        parent: parent,
        claims: { sub: String(helpers.subjectForName(username)),
                  preferred_username: username },
        surface: 'admin', label: 'Admin console',
        clientId: 'sts-admin-console', cookie: 'sts_admin' });
    };
    const pushAbout = function (short, subject, payload) {
      const claims = events.buildSet({ uri: events.CAEP_PREFIX + short,
        issuer: record.iss, audience: 'sts-admin-console',
        subject: subject,
        payload: Object.assign({ event_timestamp:
          Math.floor(Date.now() / 1000) }, payload || {}) });
      return receivers.acceptPolled('admin-console',
                                    events.signSetSync(claims));
    };
    const bySession = function (sid) {
      return { format: 'complex',
               user: { format: 'iss_sub', iss: record.iss, sub: erin },
               session: { format: 'opaque', id: sid } };
    };
    // Whatever C and D left of erin's console sessions is ended first.
    await push('session-revoked', erin);
    derived('sr-erin', 'sso-parent-1');
    derived('sr-erin', 'sso-parent-2');
    const one = await pushAbout('session-revoked', bySession('sso-parent-1'),
                          { initiating_entity: 'user' });
    const two = await pushAbout('session-revoked', bySession('sso-parent-1'),
                          { initiating_entity: 'user' });
    note(endedOf(one) === 1 && endedOf(two) === 0,
         'E1. a session-revoked naming a sign-on session ends only the ' +
         'console session derived from it, not the person\'s other one',
         JSON.stringify([one.entry.reactions, two.entry.reactions]));
    const expiry = await pushAbout('session-revoked', bySession('sso-parent-2'),
                             { initiating_entity: 'policy' });
    note(endedOf(expiry) === 0 &&
         expiry.entry.reactions.length === 1 &&
         !!expiry.entry.reactions[0].skipped,
         'E2. a session-revoked from an EXPIRY (initiating_entity policy) ' +
         'ends nothing: a renewable session outlives its parent',
         JSON.stringify(expiry.entry.reactions));
    const own = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'user', credential_type: 'password',
        change_type: 'update' });
    note(endedOf(own) === 0 && !!(own.entry.reactions[0] || {}).skipped,
         'E3. the person\'s own credential-change ends nothing',
         JSON.stringify(own.entry.reactions));
    const byAdmin = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'update' });
    note(endedOf(byAdmin) === 1,
         'E4. an administrator\'s credential-change still ends the ' +
         'person\'s console session', JSON.stringify(byAdmin.entry.reactions));
    // E4b (2026-10-27): a credential ADDED takes nothing away. A person
    // created with a password and signed in within the same second lost
    // that sign-in to the signal's delivery a moment later (run #4).
    derived('sr-erin', 'sso-parent-2b');
    const added = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'create' });
    note(endedOf(added) === 0 && !!(added.entry.reactions[0] || {}).skipped,
         'E4b. a credential an administrator ADDED (change_type create) ' +
         'ends nothing: nothing was taken away',
         JSON.stringify(added.entry.reactions));
    const swept = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'update' });
    note(endedOf(swept) === 1,
         'E4c. and the session E4b left standing was there to end: an ' +
         'update by an administrator ends it',
         JSON.stringify(swept.entry.reactions));
    // E5 (2026-09-24): a session begun AFTER the event's second is not
    // about it — delivery is asynchronous, and the person may already have
    // signed in again with the new password. One begun within it is still
    // ended.
    derived('sr-erin', 'sso-parent-3');
    const late = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'update',
        event_timestamp: Math.floor(Date.now() / 1000) - 10 });
    const current = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'update',
        event_timestamp: Math.floor(Date.now() / 1000) });
    note(endedOf(late) === 0 && endedOf(current) === 1,
         'E5. an administrator\'s credential-change from BEFORE a session ' +
         'began leaves it, and one from the second it began ends it',
         JSON.stringify([late.entry.reactions, current.entry.reactions]));

    // --- G. what a static surface holds: its client's tokens (#1042) ------
    // Since #446 and #568 the console and the portal are static
    // applications holding tokens, and no relying-party session: C and E
    // above drive the debugger-shaped sessions the call still ends. Here a
    // signal revokes the tokens the receiving surface's OWN client holds for
    // the person, and nothing else.
    const stats = require(ROOT + '/common/admin_stats');
    const cryptoNode = require('crypto');
    const token = function (username, clientId, sessionId) {
      const jti = 'sr-' + cryptoNode.randomBytes(8).toString('hex');
      const now = Math.floor(Date.now() / 1000);
      stats.recordJwt({ jti: jti, sub: String(helpers.subjectForName(username)),
        username: username, client_id: clientId, iat: now, exp: now + 3600 },
        '', { kind: 'access_token', sessionId: sessionId || '' });
      return jti;
    };
    // #2246: event_timestamp is the start of its second and issuedAt is
    // milliseconds, so a token recorded during that second is spared. A
    // case that still expects revocation stamps the record earlier.
    const stamp = function (jti, agoSeconds) {
      const record = stats.tokenRecordOf(jti);
      if (record) {
        record.issuedAt = Date.now() - (agoSeconds || 0) * 1000;
      }
    };
    const revokedOf = function (answer) {
      return ((answer.entry && answer.entry.reactions) || [])
        .reduce(function (n, r) {
          return n + (Number(r.revoked) || 0);
        }, 0);
    };
    const erinConsole = token('sr-erin', 'sts-admin-console');
    const erinPortal = token('sr-erin', 'sts-user-portal');
    const erinReport = token('sr-erin', 'sts-report');
    const frankConsole = token('sr-frank', 'sts-admin-console');
    stamp(erinConsole, 3);
    stamp(erinPortal, 3);
    stamp(erinReport, 3);
    stamp(frankConsole, 3);
    const g1 = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'update' });
    note(revokedOf(g1) === 1 && stats.isRevoked(erinConsole) &&
         !stats.isRevoked(erinPortal) && !stats.isRevoked(erinReport) &&
         !stats.isRevoked(frankConsole),
         'G1. an administrator\'s credential-change about erin revokes the ' +
         'token the CONSOLE\'s client holds for her, and not her portal or ' +
         'reports token, nor anybody else\'s console token',
         JSON.stringify([g1.entry.reactions, stats.isRevoked(erinConsole),
                         stats.isRevoked(erinPortal),
                         stats.isRevoked(frankConsole)]));
    const g1bToken = token('sr-erin', 'sts-admin-console');
    stamp(g1bToken, 3);
    const g1b = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'create' });
    note(revokedOf(g1b) === 0 && !stats.isRevoked(g1bToken),
         'G1b. a credential ADDED (change_type create) revokes no token',
         JSON.stringify(g1b.entry.reactions));
    const g2Token = token('sr-erin', 'sts-admin-console');
    const g2 = await pushAbout('credential-change',
      { format: 'iss_sub', iss: record.iss, sub: erin },
      { initiating_entity: 'admin', credential_type: 'password',
        change_type: 'update',
        event_timestamp: Math.floor(Date.now() / 1000) - 10 });
    note(revokedOf(g2) === 0 && !stats.isRevoked(g2Token),
         'G2. a token issued AFTER the event is left alone, as a session ' +
         'begun after it is', JSON.stringify(g2.entry.reactions));
    // g2's token was issued after its event. Age it now so this session
    // filter, not the same-second spare, is what leaves it.
    stamp(g2Token, 3);
    const inX = token('sr-erin', 'sts-admin-console', 'sso-x');
    const inY = token('sr-erin', 'sts-admin-console', 'sso-y');
    stamp(inX, 3);
    stamp(inY, 3);
    const g3 = await pushAbout('session-revoked', bySession('sso-x'),
                         { initiating_entity: 'user' });
    note(stats.isRevoked(inX) && !stats.isRevoked(inY) &&
         !stats.isRevoked(g2Token),
         'G3. a session-revoked naming a sign-on session revokes only the ' +
         'console tokens issued on it',
         JSON.stringify([g3.entry.reactions, stats.isRevoked(inX),
                         stats.isRevoked(inY)]));
    // The reports application, the third receiver (#1042).
    const reportRecord = receivers.streamFor('report');
    note(!!reportRecord &&
         receivers.surfaceOf(receivers.REPORT).audience === 'sts-report',
         'G4. the reports application has a stream of its own, audienced ' +
         'to sts-report', JSON.stringify(reportRecord &&
                                         reportRecord.stream_id));
    const toReport = await receivers.acceptPolled('report', events.signSetSync(
      events.buildSet({ uri: events.CAEP_PREFIX + 'credential-change',
        issuer: record.iss, audience: 'sts-report',
        subject: { format: 'iss_sub', iss: record.iss, sub: erin },
        payload: { event_timestamp: Math.floor(Date.now() / 1000),
                   initiating_entity: 'admin', credential_type: 'password',
                   change_type: 'update' } })));
    note(toReport.status === HttpStatus.ACCEPTED && toReport.entry.verified &&
         revokedOf(toReport) === 1 && stats.isRevoked(erinReport) &&
         !stats.isRevoked(erinPortal),
         'G5. delivered to the reports application, it revokes the token ' +
         'sts-report holds for erin, and not her portal token',
         JSON.stringify([toReport.status, toReport.entry.reactions]));
    note(receivers.listFor('report', {}).length >= 1 &&
         receivers.listFor('report', { person: { username: 'sr-frank',
           sub: frank, mail: '' } }).length === 0 &&
         receivers.listFor('report', { person: { username: 'sr-erin',
           sub: erin, mail: '' } }).length >= 1,
         'G6. the reports inbox holds the signal; narrowed to a person it ' +
         'is shown to erin and not to frank');
    // G7, G8 (2026-10-27): a RISC account-disabled about a person who is
    // ENABLED now was superseded — the disable ended what it had to end
    // when it happened — so it revokes nothing; about a person who is
    // disabled it still does. `sts_second_factor_doors` disables, enables
    // and signs the person in within one second.
    const pushRisc = function (short, subject, payload) {
      const claims = events.buildSet({ uri: events.RISC_PREFIX + short,
        issuer: record.iss, audience: 'sts-admin-console',
        subject: subject,
        payload: Object.assign({ event_timestamp:
          Math.floor(Date.now() / 1000) }, payload || {}) });
      return receivers.acceptPolled('admin-console',
                                    events.signSetSync(claims));
    };
    const g7Token = token('sr-erin', 'sts-admin-console');
    stamp(g7Token, 3);
    const g7 = await pushRisc('account-disabled',
      { format: 'iss_sub', iss: record.iss, sub: erin }, {});
    note(revokedOf(g7) === 0 && !stats.isRevoked(g7Token),
         'G7. an account-disabled about a person who is ENABLED now ' +
         'revokes nothing: a later enable superseded it',
         JSON.stringify(g7.entry.reactions));
    const accountState = require(ROOT + '/common/account_state');
    let disabledOk = false;
    try {
      const act = accountState.setDisabled('sr-erin', true, { by: 'test' });
      disabledOk = !!(act && act.ok !== false);
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      disabledOk = false;
    }
    // G7a (#3215): "enabled now" is asked about the one account that holds
    // the token. This one is named like erin's Kerberos principal, and erin
    // is disabled.
    const likeErin = 'sr-erin@' + String(config.value('krb5.realm'));
    ldap.createUser(likeErin, { invent: false });
    const g7aToken = token(likeErin, 'sts-admin-console');
    stamp(g7aToken, 3);
    const g7a = await pushRisc('account-disabled',
      { format: 'iss_sub', iss: record.iss,
        sub: String(helpers.subjectForName(likeErin)) }, {});
    note(disabledOk && revokedOf(g7a) === 0 && !stats.isRevoked(g7aToken),
         'G7a. nor about an account that is enabled while another, whose ' +
         'principal is spelt like its name, is disabled',
         JSON.stringify([disabledOk, g7a.entry.reactions]));
    const g8Token = token('sr-erin', 'sts-admin-console');
    // The earlier console tokens are still held. Put them in this event's
    // second so the count is this one old token, not every one above.
    [g1bToken, g2Token, inX, inY, g7Token, g7aToken].forEach(function (jti) {
      stamp(jti, 0);
    });
    stamp(g8Token, 3);
    const g8 = await pushRisc('account-disabled',
      { format: 'iss_sub', iss: record.iss, sub: erin }, {});
    note(disabledOk && revokedOf(g8) === 1 && stats.isRevoked(g8Token),
         'G8. and about a person who IS disabled it revokes the console ' +
         'token', JSON.stringify([disabledOk, g8.entry.reactions]));
    try {
      accountState.setDisabled('sr-erin', false, { by: 'test' });
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
    // G9, G10 (2026-11-10): an event with NO event_timestamp is bounded by
    // its SET's `iat`. RISC's account-credential-change-required carries
    // none (an activation link, a reset link), and it revoked every portal
    // token the person held when the poll collected it — one issued on a
    // sign-in made after the act included (`sts_portal_directory_attributes`,
    // product single-node). A SET issued ten seconds before the token leaves
    // it. One issued in the token's second leaves it too (#2246): the
    // token was recorded at or after that second's start.
    const pushUndated = function (short, subject, iatOffset) {
      const claims = events.buildSet({ uri: events.RISC_PREFIX + short,
        issuer: record.iss, audience: 'sts-user-portal',
        subject: subject, payload: {} });
      claims.iat = Math.floor(Date.now() / 1000) + iatOffset;
      return receivers.acceptPolled('user-portal',
                                    events.signSetSync(claims));
    };
    // The portal token G1 left is older than this SET. Bring it forward so
    // the SET's own iat, not an earlier stamp, is what the case holds.
    stamp(erinPortal, 0);
    const g9Token = token('sr-erin', 'sts-user-portal');
    const g9 = await pushUndated('account-credential-change-required',
      { format: 'iss_sub', iss: record.iss, sub: erin }, -10);
    note(g9.status === HttpStatus.ACCEPTED && g9.entry.verified &&
         revokedOf(g9) === 0 && !stats.isRevoked(g9Token),
         'G9. an account-credential-change-required with no ' +
         'event_timestamp, in a SET issued BEFORE the token, leaves the ' +
         'token: the SET\'s iat bounds what it is about',
         JSON.stringify([g9.status, g9.entry.reactions]));
    const g9Issued = stats.tokenRecordOf(g9Token);
    const g10Offset = Math.floor(Number(g9Issued && g9Issued.issuedAt) /
      1000) - Math.floor(Date.now() / 1000);
    const g10 = await pushUndated('account-credential-change-required',
      { format: 'iss_sub', iss: record.iss, sub: erin }, g10Offset);
    note(revokedOf(g10) === 0 && !stats.isRevoked(g9Token),
         'G10. and the same event in a SET issued in the token\'s second ' +
         'leaves it', JSON.stringify(g10.entry.reactions));

    // --- H. a RISC event reporting the person's OWN act (2026-11-03) ------
    // A person revoking their own key pair for keyCompromise on the portal
    // (#1290) sends CAEP's revoke (`user`, skipped since 2026-09-23) AND
    // RISC's credential-compromise, which has no initiating_entity — and the
    // portal acted on it, revoking the token the person had made the report
    // with (`sts_portal_signing_key`, single-node). Emitted through the
    // transmitter itself, so the txn the receiver asks about is the one the
    // act noted, then collected off the portal's own stream as its poll
    // collects it.
    const ssf = require(ROOT + '/ssf/ssf');
    const ssfStreams = require(ROOT + '/ssf/ssf_streams');
    const riscRegister = require(ROOT + '/ssf/risc');
    const portalRecord = receivers.streamFor('user-portal');
    const compromiseUri = events.RISC_PREFIX + 'credential-compromise';
    const seenJtis = [];
    const emitCompromise = async function (initiatingEntity) {
      await ssf.emitRiscAccountAct({ username: 'sr-erin',
        act: 'credentialCompromise', initiatingEntity: initiatingEntity,
        via: 'portal', values: { credential_type: 'x509' } });
      const queued = ssfStreams.queueOf(portalRecord).filter(function (one) {
        return !!one && !!one.token && !!one.claims &&
          !!(one.claims.events || {})[compromiseUri] &&
          seenJtis.indexOf(one.jti) < 0;
      });
      queued.forEach(function (one) {
        seenJtis.push(one.jti);
      });
      return queued[0] || null;
    };
    const h1Token = token('sr-erin', 'sts-user-portal');
    stamp(h1Token, 3);
    const h1Set = await emitCompromise('user');
    const h1 = h1Set
      ? await receivers.acceptPolled('user-portal', h1Set.token) : null;
    note(!!h1 && h1.status === HttpStatus.ACCEPTED && h1.entry.verified &&
         riscRegister.ownAct(h1Set.claims.sub_id, h1Set.claims.txn) &&
         revokedOf(h1) === 0 && !stats.isRevoked(h1Token) &&
         h1.entry.reactions.length >= 1 &&
         h1.entry.reactions.every(function (r) {
           return r.skipped === 'the person\'s own report';
         }),
         'H1. a RISC credential-compromise reporting the person\'s OWN act ' +
         '(their keyCompromise revoke on the portal) revokes no portal ' +
         'token: the transmitter noted its txn on the account\'s RISC row ' +
         'and the receiver leaves it alone, as it leaves the CAEP twin',
         JSON.stringify([!!h1Set, h1 && h1.entry && h1.entry.reactions,
                         stats.isRevoked(h1Token)]));
    const h2Token = token('sr-erin', 'sts-user-portal');
    stamp(h2Token, 3);
    const h2Set = await emitCompromise('admin');
    const h2 = h2Set
      ? await receivers.acceptPolled('user-portal', h2Set.token) : null;
    note(!!h2 && h2.entry.verified &&
         !riscRegister.ownAct(h2Set.claims.sub_id, h2Set.claims.txn) &&
         revokedOf(h2) >= 1 && stats.isRevoked(h2Token),
         'H2. the same event from an ADMINISTRATOR\'s act still revokes ' +
         'the portal token the person holds',
         JSON.stringify([!!h2Set, h2 && h2.entry && h2.entry.reactions]));
    const h3Token = token('sr-erin', 'sts-user-portal');
    stamp(h3Token, 3);
    const h3Set = await emitCompromise('system');
    const h3 = h3Set
      ? await receivers.acceptPolled('user-portal', h3Set.token) : null;
    note(!!h3 && revokedOf(h3) >= 1 && stats.isRevoked(h3Token),
         'H3. and a DETECTOR\'s (initiating entity system) still revokes it',
         JSON.stringify([!!h3Set, h3 && h3.entry && h3.entry.reactions]));
    const h4Token = token('sr-erin', 'sts-user-portal');
    stamp(h4Token, 3);
    const forgedTxn = await emitCompromise('admin');
    let h4 = null;
    if (forgedTxn) {
      // A SET this transmitter never noted as the person's, naming a txn
      // the register does not hold, is not the person's own.
      const claims = Object.assign({}, forgedTxn.claims,
        { jti: 'sr-h4-' + cryptoNode.randomBytes(6).toString('hex'),
          txn: 'sr-h4-unknown-txn' });
      h4 = await receivers.acceptPolled('user-portal',
                                        events.signSetSync(claims));
    }
    note(!!h4 && revokedOf(h4) >= 1 && stats.isRevoked(h4Token),
         'H4. a txn the account\'s row does not name is not the person\'s ' +
         'own: the event acts',
         JSON.stringify([!!forgedTxn, h4 && h4.entry && h4.entry.reactions]));

    // --- J. a policy saved before the agent rules (#3028) ------------------
    const listing = function (policy, name) {
      xacmlStore.write(name, xacmlXml.writePolicy(policy), { enabled: true });
      const row = require(ROOT + '/xacml/xacml_admin').policiesJson()
        .policies.filter(function (one) {
          return one.name === name;
        })[0];
      xacmlStore.remove(name);
      return row.problems;
    };
    const older = Object.assign({}, plain.policy, { rules:
      plain.policy.rules.filter(function (rule) {
        return !/(suspend|score)-agent$/.test(String(rule.id));
      }) });
    const lacks = listing(older, 'signal-response');
    note(older.rules.length === plain.policy.rules.length - 2 &&
         lacks.length === 2 && /signal-suspend-agent/.test(lacks[0]) &&
         /signal-score-agent/.test(lacks[1]) &&
         /signal-response template/.test(lacks[1]),
         'J1. the policies page says which agent rules a saved policy lacks',
         JSON.stringify(lacks));
    note(listing(plain.policy, 'signal-response').length === 0,
         'J2. and nothing of one that has them');
    note(listing(older, 'signal-response-spare').length === 0,
         'J3. nor of a policy this realm does not ask');

    // --- D. a disabled policy ----------------------------------------------
    const written = xacmlStore.write('signal-response',
      xacmlXml.writePolicy(plain.policy), { enabled: false });
    consoleSession('sr-erin');
    const refused = await push('session-revoked', erin);
    const decided = pep.decide({ event: 'session-revoked', family: 'caep',
                                 surface: 'admin-console', level: '' });
    xacmlStore.remove('signal-response');
    note(written && written.ok && endedOf(refused) === 0 &&
         refused.entry.reactions.length === 0 &&
         /DISABLED/.test(String(decided.why)),
         'D1. a disabled policy decides nothing, and nothing is ended',
         JSON.stringify([written && written.why, decided.why]));
    config.clearOverride('ssf.actOnSignalsInDevelopment');

    // --- F. product refuses an unverified SET (#117) ------------------------
    const http = require('http');
    const app = require(ROOT + '/common/app');
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const pushAtReceive = function (token) {
      return new Promise(function (resolve) {
        const req = http.request({ host: '127.0.0.1',
          port: server.address().port, path: '/ssf/receive', method: 'POST',
          headers: { 'content-type': 'application/secevent+jwt',
                     'content-length': Buffer.byteLength(token) } },
        function (res) {
          let text = '';
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, text: text });
          });
        });
        req.end(token);
      });
    };
    const forgedToken = function () {
      const claims = events.buildSet({ uri: events.CAEP_PREFIX +
        'session-revoked', issuer: record.iss, audience: 'sts-admin-console',
        subject: { format: 'iss_sub', iss: record.iss, sub: erin },
        payload: { event_timestamp: Math.floor(Date.now() / 1000) } });
      const token = events.signSetSync(claims);
      return token.slice(0, -4) + (token.slice(-4) === 'AAAA' ? 'BBBB'
                                                             : 'AAAA');
    };
    config.setOverride('ssf.receiveRequireSignature', false);
    // DELETED BY #593: the test peer is that push receiver now, so a SET
    // pushed at /ssf/receive finds an unrouted path in development too.
    const devReceive = await pushAtReceive(forgedToken());
    config.setOverride('global.mode', 'product');
    let prodInternal = null;
    try {
      prodInternal = await push('session-revoked', erin, {}, true);
    } finally {
      config.clearOverride('global.mode');
      config.clearOverride('ssf.receiveRequireSignature');
      server.close();
    }
    note(devReceive.status === HttpStatus.NOT_FOUND &&
         /Cannot POST \/ssf\/receive/.test(devReceive.text),
         'F1. there is no /ssf/receive, in development either (#593)',
         devReceive.status + ' ' + devReceive.text.slice(0, 200));
    note(prodInternal.status === HttpStatus.BAD_REQUEST &&
         prodInternal.body.err === 'invalid_key' &&
         prodInternal.entry.reactions.length === 0,
         'F2. product refuses one at the console\'s receiver with ' +
         'invalid_key, the setting off (#117)',
         JSON.stringify([prodInternal.status,
                         prodInternal.body && prodInternal.body.err]));

    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'signal-response-' + process.pid + '-' +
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
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', SR_ROOT: ROOT, SR_OUT: out }),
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
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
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
  name: 'signal_response',
  describe: 'this service\'s own surfaces acting on the signals they ' +
            'receive (#62): the signal-response policy and its round trips, ' +
            'its decisions, the console\'s own session ended for the ' +
            'person named — observed in development, once, never for ' +
            'somebody else and never on an unverified SET — and a disabled ' +
            'policy ending nothing',
  run: run
};
