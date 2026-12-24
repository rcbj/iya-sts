// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/token_standing.js
// ===========================================================================
// A TOKEN IS JUDGED IN THE REALM THAT ISSUED IT (common/token_standing.ts).
//
// In a CHILD PROCESS with the whole stack on an ephemeral port, a second
// realm, and a service administrator's tokens minted as the token endpoint
// mints them:
//
//   1. a token of the default realm is accepted at both realms' management
//      APIs, and stops at both when it is revoked, when its account is
//      disabled, when its account's registration status blocks it, and when
//      its sign-on session ends;
//   2. what happens to somebody of the same NAME in the other realm is not
//      about this token;
//   3. a realm's own token is judged in that realm;
//   4. where the records cannot be read the request is refused 503, and
//      nothing is assumed (STS-API-0154, STS-REPORT-0064);
//   5. a token is revoked, or restored, only in the realm that issued it
//      (STS-ADMIN-1137), and anywhere else nothing is recorded;
//   6. `getOrThrow()` of an on-demand store throws what `get()` answers
//      absent for, and a read that failed is never remembered as absent.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'token_standing',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.AG_ROOT;
  // The console's DPoP key, and the tokens minted bound to it (#446).
  // Made when first used, once the stack is built: requiring the key's
  // modules first would build their instances before the composition root.
  let dpopKit = null;
  const DPOP = {
    get jkt() {
      dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
        .consoleDpop(ROOT_DIR);
      return dpopKit.jkt;
    },
    headers: function (method, url, token) {
      dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
        .consoleDpop(ROOT_DIR);
      return dpopKit.headers(method, url, token);
    }
  };
  const BOUND = {};
  const OUT = process.env.AG_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function call(port, method, urlPath, token, body) {
    return new Promise(function (resolve, reject) {
      const text = body === undefined ? null : JSON.stringify(body);
      const headers = { accept: 'application/json' };
      // A CONSOLE token is DPoP-bound since the cutover (#446) and goes
      // with its proof; any other is a Bearer token as it always was.
      if (token && BOUND[token]) {
        Object.assign(headers, DPOP.headers(method, 'http://127.0.0.1:' +
                                            port + urlPath.split('?')[0],
                                            token));
      } else if (token) {
        headers.authorization = 'Bearer ' + token;
      }
      if (text) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = Buffer.byteLength(text);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
                                 path: urlPath, method: method,
                                 headers: headers }, function (res) {
        let raw = '';
        res.on('data', function (d) { raw += d; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: raw, json: json });
        });
      });
      req.on('error', reject);
      if (text) {
        req.write(text);
      }
      req.end();
    });
  }
  function settle() {
    // The HTTP row is written when the response has finished.
    return new Promise(function (res) { setTimeout(res, 40); });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const realms = require(ROOT_DIR + '/common/realms');
    const rbac = require(ROOT_DIR + '/admin-ui/admin_rbac');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const audit = require(ROOT_DIR + '/common/audit');
    const stats = require(ROOT_DIR + '/common/admin_stats');
    const accountState = require(ROOT_DIR + '/common/account_state');
    const credentials = require(ROOT_DIR + '/common/credentials');
    const TokenStanding = require(ROOT_DIR + '/common/token_standing');
    const authn = require(ROOT_DIR + '/authn/authn');
    const helpers = require(ROOT_DIR + '/common/helpers');

    // A store of its own, declared before any reader is installed.
    const demand = realms.map({ persist: 'test.token_standing',
                                onDemand: { maxEntries: 10 } });
    // The shape of the revoked set: its keys held, its rows not.
    const keyed = realms.map({ persist: 'test.token_standing.keyed',
      onDemand: { maxEntries: 10, keysResident: true } });

    const stamp = String(process.pid);
    const OTHER = 'ts-' + stamp;
    const made = realms.create({ id: OTHER, name: OTHER,
                                 domain: OTHER + '.example.net' });
    note(made && made.ok !== false && !!realms.get(OTHER),
         'precondition: a second realm', JSON.stringify(made).slice(0, 200));
    const inDefault = function (fn) {
      return realms.run(realms.DEFAULT_REALM, fn);
    };
    const inOther = function (fn) {
      return realms.run(realms.get(OTHER), fn);
    };
    const inRealmOf = function (id, fn) {
      return id ? inOther(fn) : inDefault(fn);
    };
    const person = function (tag) {
      const name = 'ts-' + tag + '-' + stamp;
      [inDefault, inOther].forEach(function (where) {
        where(function () {
          ldap.createUser(name, { invent: false });
          rbac.grant(name, 'write', { via: 'test' });
        });
      });
      return name;
    };
    // Somebody else holds the role throughout, so a roster is never empty.
    person('keeper');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const fakeRes = function () {
      const out = {};
      out.set = function () { return out; };
      out.append = function () { return out; };
      return out;
    };
    const mint = async function (realmId, name, sessionId, sub) {
      const at = base + (realmId ? '/realm/' + realmId : '');
      const token = await inRealmOf(realmId, function () {
        return oauth2.accessTokenAsync(at, Object.assign({
          audience: at + '/admin-api', scope: 'admin:read admin:write',
          client_id: 'sts-admin-console', username: name,
          sub: sub || helpers.subjectForName(name),
          jkt: DPOP.jkt },
          sessionId ? { session_id: sessionId } : {}));
      });
      BOUND[token] = true;
      return token;
    };
    const jtiOf = function (token) {
      return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
        .toString('utf8')).jti;
    };
    const HERE = '/admin-api/groups?per=1';
    const THERE = '/realm/' + OTHER + '/admin-api/groups?per=1';
    const WRITE = '/realm/' + OTHER + '/admin-api/config/set';
    const both = async function (token) {
      const a = await call(port, 'GET', HERE, token);
      const b = await call(port, 'GET', THERE, token);
      const c = await call(port, 'POST', WRITE, token,
                           { key: 'groups.claim', value: 'true' });
      return [a, b, c];
    };
    const all = function (answers, status) {
      return answers.every(function (one) { return one.status === status; });
    };
    const said = function (answers) {
      return answers.map(function (one) {
        return one.status + ' ' + one.text.replace(/\s+/g, ' ').slice(0, 90);
      }).join(' | ');
    };
    const rowsOf = function (code) {
      return inOther(function () {
        return audit.list().filter(function (event) {
          return event.errorCode === code;
        }).length;
      });
    };

    // --- 1. each thing that ends a token, asked at both realms ------------
    const ends = [
      ['revoked', 'STS-API-0122', function (name, token) {
        inDefault(function () {
          stats.revoke(jtiOf(token), 'a test');
        });
      }],
      // The lock alone, as a directory write sets it: `setDisabled()` also
      // revokes what the person holds, which is the case above.
      ['disabled', 'STS-API-0122', function (name) {
        inDefault(function () {
          credentials.setAccountDisabled(name, true);
        });
      }],
      // The same, for a token whose subject is no entry's (a pairwise one):
      // its person is the username it carries.
      ['pairwise', 'STS-API-0122', function (name) {
        inDefault(function () {
          credentials.setAccountDisabled(name, true);
        });
      }],
      ['registration', 'STS-SREG-0014', function (name) {
        inDefault(function () {
          ldap.setRegistrationFacts(name,
            { status: 'pending-verification' });
        });
      }],
      ['session', 'STS-API-0126', function (name, token, session) {
        inDefault(function () {
          authn.endSessionById(session.id, 'a test signing out', 'admin');
        });
      }]
    ];
    for (const [tag, code, act] of ends) {
      const name = person(tag);
      const session = tag !== 'session' ? null : inDefault(function () {
        return authn.startSession(fakeRes(), name, ['pwd'], '1',
                                  'password', {});
      });
      const token = await mint('', name, session && session.id,
                               tag === 'pairwise' ? 'pw-' + stamp : '');
      const before = await both(token);
      note(all(before, HttpStatus.OK), '1. ' + tag + ': before, the token ' +
           'reads and writes in both realms', said(before));
      const rows = rowsOf(code);
      act(name, token, session);
      const after = await both(token);
      await settle();
      note(all(after, HttpStatus.UNAUTHORIZED) &&
           after.every(function (one) {
             return one.json && one.json.error === 'invalid_token';
           }), '1. ' + tag + ': after, it is refused 401 invalid_token in ' +
           'both', said(after));
      note(rowsOf(code) >= rows + 2, '1. ' + tag + ': recorded under ' + code +
           ' in the realm that was asked', rows + ' -> ' + rowsOf(code));
    }

    // --- 2. the same name in the other realm ------------------------------
    const twin = person('twin');
    const twinToken = await mint('', twin);
    inOther(function () {
      accountState.setDisabled(twin, true, { actor: 'test' });
    });
    const twinAnswers = await both(twinToken);
    note(all(twinAnswers, HttpStatus.OK), '2. disabling the other realm\'s ' +
         'person of the same name does not end this token',
         said(twinAnswers));

    // --- 3. a realm's own token -------------------------------------------
    const local = person('local');
    const localToken = await mint(OTHER, local);
    let r = await call(port, 'GET', THERE, localToken);
    note(r.status === HttpStatus.OK, '3. a realm\'s own token is accepted ' +
         'there', said([r]));
    inOther(function () {
      stats.revoke(jtiOf(localToken), 'a test');
    });
    r = await call(port, 'GET', THERE, localToken);
    note(r.status === HttpStatus.UNAUTHORIZED, '3. and refused once revoked ' +
         'there', said([r]));

    // --- 4. records that cannot be read -----------------------------------
    const kept = person('unread');
    const keptToken = await mint('', kept);
    const real = stats.sessionIdOfJtiOrThrow;
    stats.sessionIdOfJtiOrThrow = function () {
      throw new Error('a test: the register cannot be read');
    };
    const unread = await both(keptToken);
    const reportToken = await inDefault(function () {
      return oauth2.accessTokenAsync(base, {
        audience: base + '/report-api', scope: 'report:use',
        client_id: 'sts-report', username: kept, sub: kept, jkt: DPOP.jkt });
    });
    BOUND[reportToken] = true;
    const unreadReport = [
      await call(port, 'GET', '/report-api/catalog', reportToken),
      await call(port, 'GET', '/realm/' + OTHER + '/report-api/catalog',
                 reportToken)];
    stats.sessionIdOfJtiOrThrow = real;
    note(all(unread, HttpStatus.SERVICE_UNAVAILABLE) &&
         unread[1].json.error === 'temporarily_unavailable',
         '4. the management API refuses 503 what it cannot judge',
         said(unread));
    note(all(unreadReport, HttpStatus.SERVICE_UNAVAILABLE),
         '4. and so does the report API', said(unreadReport));
    const again = await both(keptToken);
    note(all(again, HttpStatus.OK), '4. and the token stands again when they ' +
         'can be read', said(again));
    note(TokenStanding.refusal({ jti: 'x' }, 'no-such-realm-' + stamp) ===
         'unreadable', '4. a realm that is gone is not one that says yes');

    // AN AGENT WORKS IN ONE REALM (#3028): its token stands at home and at
    // no other realm, by whatever name the token gives it. Who is an agent
    // is the register's answer, given here for it.
    const agentsModule = require(ROOT_DIR + '/common/agents');
    const realIsAgent = agentsModule.actorIsAgent;
    const known = person('agentless');
    const knownToken = await mint('', known);
    const seenIn = [];
    let answer = function () { return false; };
    agentsModule.actorIsAgent = function (actor) {
      seenIn.push(realms.currentId());
      return answer(actor);
    };
    const knownReport = await inDefault(function () {
      return oauth2.accessTokenAsync(base, { audience: base + '/report-api',
        scope: 'report:admin', client_id: 'sts-report', username: known,
        sub: helpers.subjectForName(known), jkt: DPOP.jkt });
    });
    BOUND[knownReport] = true;
    const elsewhere = async function () {
      const out = [];
      for (const [token, path] of [[knownToken, '/admin-api/groups?per=1'],
        [knownReport, '/report-api/catalog']]) {
        out.push([await call(port, 'GET', path, token),
          await call(port, 'GET', '/realm/' + OTHER + path, token)]);
      }
      return out;
    };
    const notAgent = await elsewhere();
    note(notAgent.every(function (pair) {
      return pair[1].status !== HttpStatus.UNAUTHORIZED;
    }) && notAgent[0][1].status === HttpStatus.OK,
         '4. who is no agent reaches another realm as before',
         notAgent.map(said).join(' / '));
    note(seenIn.length > 0 && seenIn.every(function (id) {
      return id === realms.DEFAULT_ID;
    }), '4. and it is asked of the realm that issued the token',
         JSON.stringify(seenIn));
    answer = function (actor) { return actor.name === known; };
    const isAgent = await elsewhere();
    note(isAgent[0][0].status === HttpStatus.OK && isAgent.every(
      function (pair) {
        return pair[0].status === notAgent[isAgent.indexOf(pair)][0].status &&
          pair[1].status === HttpStatus.UNAUTHORIZED &&
          pair[1].json.error === 'invalid_token';
      }), '4. an agent\'s token stands in its realm and is refused in ' +
          'another, by the management API and the report API',
         isAgent.map(said).join(' / '));
    answer = function () { throw new Error('a test: it cannot be read'); };
    const unsure = await elsewhere();
    note(unsure[0][0].status === HttpStatus.OK && unsure.every(
      function (pair) {
        return pair[1].status === HttpStatus.SERVICE_UNAVAILABLE;
      }), '4. and a register that cannot be read refuses 503 there',
         unsure.map(said).join(' / '));
    // By every name a token gives: its subject, its client, its actors.
    const asks = [];
    answer = function (actor) {
      asks.push(actor);
      return false;
    };
    TokenStanding.refusal({ jti: 'y-' + stamp, sub: 'urn:x', username: 'u',
      client_id: 'c', act: { sub: 'urn:sts:client:a',
        act: { sub: 'urn:sts:client:b' } } }, realms.DEFAULT_ID, OTHER);
    note(asks.length === 1 && asks[0].sub === 'urn:x' &&
         asks[0].clientId === 'c' &&
         ['urn:sts:client:a', 'urn:sts:client:b'].every(function (one) {
           return asks[0].parties.indexOf(one) >= 0;
         }), '4. asked of the subject, the client and every actor',
         JSON.stringify(asks));
    agentsModule.actorIsAgent = realIsAgent;

    // The report API, for a token that ends.
    const reports = function () {
      return Promise.all(['', '/realm/' + OTHER].map(function (prefix) {
        return call(port, 'GET', prefix + '/report-api/catalog', reportToken);
      }));
    };
    const reportBefore = await reports();
    inDefault(function () {
      stats.revoke(jtiOf(reportToken), 'a test');
    });
    const reportAfter = await reports();
    note(reportBefore.every(function (one) {
      return one.status !== HttpStatus.UNAUTHORIZED;
    }) && all(reportAfter, HttpStatus.UNAUTHORIZED),
         '4. a revoked report token is refused at both realms',
         said(reportBefore) + ' -> ' + said(reportAfter));

    // Its registration status alone (#1395).
    const waiting = person('waiting');
    const waitingToken = await inDefault(function () {
      return oauth2.accessTokenAsync(base, {
        audience: base + '/report-api', scope: 'report:use',
        client_id: 'sts-report', username: waiting,
        sub: helpers.subjectForName(waiting), jkt: DPOP.jkt });
    });
    BOUND[waitingToken] = true;
    const waitingAsk = function () {
      return Promise.all(['', '/realm/' + OTHER].map(function (prefix) {
        return call(port, 'GET', prefix + '/report-api/catalog',
                    waitingToken);
      }));
    };
    const doorRows = function (where) {
      return where(function () {
        return audit.list().filter(function (event) {
          return event.action === 'authentication.refused' &&
            event.errorCode === 'STS-SREG-0014' &&
            JSON.stringify(event).indexOf('report-api') >= 0;
        }).length;
      });
    };
    const waitingBefore = await waitingAsk();
    inDefault(function () {
      ldap.setRegistrationFacts(waiting, { status: 'pending-verification' });
    });
    const rowsBefore = [doorRows(inDefault), doorRows(inOther)];
    const waitingAfter = await waitingAsk();
    await settle();
    const rowsAfter = [doorRows(inDefault), doorRows(inOther)];
    note(waitingBefore.every(function (one) {
      return one.status !== HttpStatus.UNAUTHORIZED;
    }) && all(waitingAfter, HttpStatus.UNAUTHORIZED) &&
         rowsAfter[0] === rowsBefore[0] + 1 &&
         rowsAfter[1] === rowsBefore[1] + 1,
         '4. a report token whose account\'s registration status blocks it ' +
         'is refused, and recorded under STS-SREG-0014 in the realm that ' +
         'was asked', said(waitingBefore) + ' -> ' + said(waitingAfter) +
         ' ' + rowsBefore + ' -> ' + rowsAfter);

    // The account API asks its own realm the same.
    const mine = person('mine');
    const mineToken = await inDefault(function () {
      return oauth2.accessTokenAsync(base, {
        audience: base + '/account-api', scope: 'account:manage',
        client_id: 'sts-user-portal', username: mine,
        sub: helpers.subjectForName(mine), jkt: DPOP.jkt });
    });
    BOUND[mineToken] = true;
    const mineBefore = await call(port, 'GET', '/account-api/me', mineToken);
    stats.sessionIdOfJtiOrThrow = function () {
      throw new Error('a test: the register cannot be read');
    };
    const mineUnread = await call(port, 'GET', '/account-api/me', mineToken);
    stats.sessionIdOfJtiOrThrow = real;
    note(mineBefore.status === HttpStatus.OK &&
         mineUnread.status === HttpStatus.SERVICE_UNAVAILABLE &&
         mineUnread.json.error === 'temporarily_unavailable',
         '4. the account API refuses 503 what it cannot judge',
         said([mineBefore, mineUnread]));

    // What an agent's token rests on, asked at the one place all three APIs
    // ask (#3028).
    const renewal = require(ROOT_DIR + '/oauth-oidc/agent_renewal');
    const worker = person('worker');
    const agentTokens = [['management', await mint('', worker),
                          [HERE, THERE]]];
    for (const [what, client, scope, at] of [
      ['report', 'sts-report', 'report:use', '/report-api/catalog'],
      ['account', 'sts-user-portal', 'account:manage', '/account-api/me']]) {
      const token = await inDefault(function () {
        return oauth2.accessTokenAsync(base, {
          audience: base + at.replace(/[/][^/]+$/, ''), scope: scope,
          client_id: client, username: worker,
          sub: helpers.subjectForName(worker), jkt: DPOP.jkt });
      });
      BOUND[token] = true;
      agentTokens.push([what, token, [at]]);
    }
    const realEnded = renewal.ended;
    const over = new Set(agentTokens.map(function (one) {
      return jtiOf(one[1]);
    }));
    for (const [what, token, paths] of agentTokens) {
      const answers = [];
      for (const path of paths) {
        renewal.ended = realEnded;
        const stood = await call(port, 'GET', path, token);
        renewal.ended = function (claims) {
          return over.has(claims.jti) ? 'STS-AGENT-0395'
            : realEnded.apply(renewal, arguments);
        };
        answers.push([stood, await call(port, 'GET', path, token)]);
      }
      renewal.ended = realEnded;
      note(answers.every(function (pair) {
        return pair[0].status !== HttpStatus.UNAUTHORIZED &&
          pair[1].status === HttpStatus.UNAUTHORIZED &&
          pair[1].json.error === 'invalid_token';
      }), '4. the ' + what + ' API refuses a token whose delegation has ' +
         'ended', answers.map(said).join(' / '));
    }

    // And the account API asks for the registration status (#1395).
    const statusRows = function () {
      return inDefault(function () {
        return audit.list().filter(function (event) {
          return event.action === 'authentication.refused' &&
            event.errorCode === 'STS-SREG-0014' &&
            JSON.stringify(event).indexOf('account-api') >= 0;
        }).length;
      });
    };
    const statusBefore = statusRows();
    inDefault(function () {
      ldap.setRegistrationFacts(mine, { status: 'pending-verification' });
    });
    const mineWaiting = await call(port, 'GET', '/account-api/me', mineToken);
    await settle();
    note(mineWaiting.status === HttpStatus.UNAUTHORIZED &&
         mineWaiting.json.error === 'invalid_token' &&
         statusRows() === statusBefore + 1,
         '4. an account API token whose account\'s registration status ' +
         'blocks it is refused, and recorded under STS-SREG-0014',
         said([mineWaiting]) + ' ' + statusRows());

    // --- 5. a token is revoked in the realm that issued it ----------------
    const actions = require(ROOT_DIR + '/admin-core/admin_actions');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const foreign = person('foreign');
    const ofDefault = await mint('', foreign);
    const ofOther = await mint(OTHER, foreign);
    const wrongPlace = [
      ['the default realm\'s, at the other', inOther, ofDefault, inDefault],
      ['the other realm\'s, at the default', inDefault, ofOther, inOther]];
    for (const [what, at, token, home] of wrongPlace) {
      const listed = at(function () { return stats.revokedCount(); });
      const answers = at(function () {
        return [
          actions.tokenAction({ action: 'revoke', target: token }),
          actions.tokenAction({ action: 'restore', target: token }),
          actions.logoutAction({ action: 'restore-token', user: foreign,
                                 jti: token })];
      });
      const text = JSON.stringify(answers);
      note(answers.every(function (a) {
        return a.ok === false && errorCodes.codeOf(a) === 'STS-ADMIN-1137';
      }) && text.indexOf(token) < 0 &&
        (home === inOther ? text.indexOf(OTHER) >= 0
          : /default realm/.test(text)) &&
        at(function () { return stats.revokedCount(); }) === listed &&
        !at(function () { return stats.isRevoked(jtiOf(token)); }),
           '5. revoking or restoring ' + what + ' is refused, names the ' +
           'realm that can, and records nothing', text.slice(0, 400));
      const rightPlace = home(function () {
        return actions.tokenAction({ action: 'revoke', target: token });
      });
      note(rightPlace.ok === true && home(function () {
        return stats.isRevoked(jtiOf(token));
      }), '5. and the realm that issued it revokes it',
           JSON.stringify(rightPlace));
    }
    // The register is capped: a token it no longer holds is still known by
    // its signature.
    const dropped = await mint('', foreign);
    const recordOf = stats.tokenRecordOf;
    stats.tokenRecordOf = function () { return null; };
    const byKey = inDefault(function () {
      return actions.tokenAction({ action: 'revoke', target: dropped });
    });
    const byNoKey = inOther(function () {
      return actions.tokenAction({ action: 'revoke', target: dropped });
    });
    stats.tokenRecordOf = recordOf;
    note(byKey.ok === true && byNoKey.ok === false, '5. a token the ' +
         'register no longer holds is known by this realm\'s signature',
         JSON.stringify([byKey, byNoKey]).slice(0, 300));

    // --- 6. the store's own question, over the bridge -----------------------
    // The real reader over a store that fails when told to.
    const minted = require(ROOT_DIR + '/persistence/persistence_minted');
    const PLAIN = 'test.token_standing';
    const KEYED = 'test.token_standing.keyed';
    let failing = true;
    const bridgeSaid = 'a test: the store did not answer';
    let queries = 0;
    let body = null;
    minted.setDemandBridge({ query: function () {
      queries += 1;
      if (failing) {
        throw new Error(bridgeSaid);
      }
      return body ? { body: body } : null;
    } });
    // What is said of a row, counted where each line is given its code.
    const said84 = { count: 0 };
    const said85 = { count: 0 };
    const realTag = errorCodes.tag;
    errorCodes.tag = function (code) {
      if (code === 'STS-STORE-0084') {
        said84.count += 1;
      }
      if (code === 'STS-STORE-0085') {
        said85.count += 1;
      }
      return realTag.apply(errorCodes, arguments);
    };
    // The clock, moved past the seconds a failed read is not asked again for.
    const clock = Date.now;
    let ahead = 0;
    Date.now = function () {
      return clock() + ahead;
    };
    const later = function () {
      ahead += 6000;
    };
    realms.setOnDemandReader({
      active: function (handle) {
        return handle === PLAIN || handle === KEYED;
      },
      journalled: function () { return false; },
      digestOf: minted.keyColumnOf,
      read: minted.onDemandRead
    });
    const asked = function (store, key) {
      try {
        return { answer: store.getOrThrow(key) };
      } catch (e) {
        return { error: String((e && e.message) || e) };
      }
    };
    const strictFirst = asked(demand, 'a');
    note(String(strictFirst.error).indexOf(bridgeSaid) >= 0,
         '6. getOrThrow() throws the store\'s own failure',
         JSON.stringify(strictFirst));
    const plain = demand.get('b');
    const strictAfter = asked(demand, 'b');
    note(plain === undefined && /could not be read/.test(strictAfter.error),
         '6. and still does after get() answered absent for the same row',
         JSON.stringify(strictAfter));
    const keyedHandle = realms.handleFor(KEYED);
    keyedHandle.residentAdd(realms.DEFAULT_ID,
      minted.keyColumnOf(KEYED, realms.DEFAULT_ID, 'c'));
    const knownBefore = keyed.has('c');
    keyed.get('c');
    note(knownBefore && keyed.has('c'), '6. a read that failed does not ' +
         'make a key this process holds unknown',
         knownBefore + ' ' + keyed.has('c'));

    // For a few seconds it is not asked again.
    queries = 0;
    said84.count = 0;
    const twice = [asked(demand, 'w'), asked(demand, 'w')];
    const plainMeanwhile = demand.get('w');
    note(twice.every(function (one) {
      return /could not be read/.test(one.error);
    }) && plainMeanwhile === undefined && queries === 1 &&
         said84.count === 1, '6. two strict reads in a row both throw, with ' +
         'one query and one line in the log',
         JSON.stringify([twice, queries, said84.count]));
    failing = false;
    const keystore = require(ROOT_DIR + '/common/keystore');
    // No key seals anything in this process: the text stands for the body.
    const realOpen = keystore.open;
    keystore.open = function (text) { return text; };
    body = JSON.stringify({ n: 1 });
    const stillKnown = asked(demand, 'w');
    later();
    const found = asked(demand, 'w');
    note(/could not be read/.test(stillKnown.error) && !!found.answer &&
         found.answer.n === 1, '6. after them it is read again, and found',
         JSON.stringify([stillKnown, found]));
    const demandHandle = realms.handleFor(PLAIN);
    const failOn = function (key) {
      failing = true;
      const failed = asked(demand, key);
      failing = false;
      return !!failed.error;
    };
    const failedX = failOn('x');
    demandHandle.forgetAbsent(realms.DEFAULT_ID, 'x');
    const elsewhere = asked(demand, 'x');
    const failedY = failOn('y');
    demand.set('y', { n: 2 });
    const written = asked(demand, 'y');
    demand.dropHeld(realms.DEFAULT_ID, 'y');
    const reread = asked(demand, 'y');
    note(failedX && !!elsewhere.answer && failedY && !!written.answer &&
         written.answer.n === 2 && !!reread.answer,
         '6. a write meanwhile, here or in another process, is seen at once',
         JSON.stringify([elsewhere, written, reread]));
    // A row that will not open: the same, and one line whoever asks.
    body = 'not a sealed row';
    keystore.open = function () { return null; };
    queries = 0;
    said85.count = 0;
    const shut = [asked(demand, 'z'), asked(demand, 'z')];
    minted.onDemandRead(PLAIN, realms.DEFAULT_ID, 'z');
    keystore.open = realOpen;
    note(shut.every(function (one) {
      return !!one.error;
    }) && queries === 2 && said85.count === 1, '6. a row that will not open ' +
         'is asked for once and said once',
         JSON.stringify([shut, queries, said85.count]));
    body = null;
    later();
    const strictAbsent = asked(demand, 'b');
    keyed.get('c');
    note(!strictAbsent.error && strictAbsent.answer === undefined &&
         !keyed.has('c'), '6. control: the store\'s own "absent" is ' +
         'answered, and remembered', JSON.stringify(strictAbsent));

    // Several at once, one of them there and not to be opened.
    realms.setOnDemandReader({
      active: function (handle) { return handle === PLAIN; },
      journalled: function () { return false; },
      digestOf: minted.keyColumnOf,
      readMany: async function (handle, realmId, keys, unread) {
        unread.push('d');
        return new Map();
      },
      read: function () { throw new Error('asked again'); }
    });
    await demand.warm(['d', 'e']);
    note(/a moment ago/.test(asked(demand, 'd').error) &&
         !asked(demand, 'e').error,
         '6. a row that will not open is not remembered as absent when ' +
         'several are read, and one that is absent is',
         JSON.stringify([asked(demand, 'd'), asked(demand, 'e')]));
    realms.setOnDemandReader(null);
    errorCodes.tag = realTag;
    Date.now = clock;

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ts-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  AG_ROOT: ROOT, AG_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'token_standing',
  describe: 'an access token is judged in the realm that issued it, ' +
            'whichever realm it is used at',
  run: run
};
