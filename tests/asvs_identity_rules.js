// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/asvs_identity_rules.js
//
// Two rules about proving who somebody is. A second factor is cleared only
// with a statement of how the person was verified (#1504), and a password may
// not contain a word that identifies the organization or service (#1505).

const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({ name: 'asvs_identity_rules',
  level: process.env.LOG_LEVEL || 'info' });

function withSettings(config, pairs, fn) {
  const keys = Object.keys(pairs);
  keys.forEach(function (key) {
    config.setOverride(key, pairs[key]);
  });
  const done = function () {
    keys.forEach(function (key) {
      config.clearOverride(key);
    });
  };
  return Promise.resolve().then(fn).then(function (out) {
    done();
    return out;
  }, function (e) {
    done();
    throw e;
  });
}

async function run(t) {
  const config = require(ROOT + '/common/config');
  const actions = require(ROOT + '/admin-core/admin_actions');
  const policy = require(ROOT + '/common/password_policy');
  const ctx = { actor: 'tester', via: 'console' };
  const refusedForEvidence = async function (action, body) {
    const answer = await actions.usersAction(
      Object.assign({ action: action }, body), ctx);
    return JSON.stringify(answer || {}).indexOf('`evidence`') >= 0;
  };
  const ACTIONS = ['clear-totp', 'clear-key', 'clear-backup-codes',
    'clear-email-factor'];

  await withSettings(config, { 'global.mode': 'product' }, async function () {
    for (const action of ACTIONS) {
      t.equal(await refusedForEvidence(action, { user: 'nobody-x' }), true,
              'product: ' + action + ' is refused with no evidence');
      t.equal(await refusedForEvidence(action,
        { user: 'nobody-x', evidence: 'short' }), true,
              'product: ' + action + ' is refused with too little evidence');
      t.equal(await refusedForEvidence(action,
        { user: 'nobody-x', evidence: 'video call, passport checked' }), false,
              'product: ' + action + ' goes on with a statement');
    }
  });
  for (const action of ACTIONS) {
    t.equal(await refusedForEvidence(action, { user: 'nobody-x' }), false,
            'development: ' + action + ' asks for no statement');
  }

  // #1520: ending every session is one instant, read when a session is.
  const authn = require(ROOT + '/authn/authn');
  const started = { startedAt: Date.now() - 1000, expires: Date.now() + 60000 };
  t.equal(authn.sessionEnded(started), '', 'a live session is live');
  config.setOverride('authn.sessionsEndedBefore', String(Date.now()));
  t.equal(authn.sessionEnded(started), 'expired',
          'a session from before the instant has ended');
  t.equal(authn.sessionEnded({ startedAt: Date.now() + 5000,
                               expires: Date.now() + 60000 }), '',
          'one started after it has not');
  config.clearOverride('authn.sessionsEndedBefore');
  await tokensEndWithEverySession(t, config, authn, actions);
  theButtonSaysWhatItReaches(t);

  const words = function (password) {
    return policy.problemsWith(password, { minLength: 12, history: 0 })
      .filter(function (one) {
        return one.indexOf('known by') >= 0;
      }).length;
  };
  await withSettings(config, { 'security.passwordContextWords': 'Acme,xy' },
                     function () {
      t.equal(words('correct horse battery staple'), 0,
              'an ordinary passphrase passes');
      t.equal(words('my-acme-password-long'), 1, 'a listed word is refused');
      t.equal(words('MY ACME PASSWORD LONG'), 1, 'whatever its case');
      t.equal(words('a-c-m-e-password-long'), 1, 'or its punctuation');
      t.equal(words('@cm3 password long enough'), 1, 'or its letter swaps');
      t.equal(words('oxygen xylophone xy words'), 0,
              'a word under four letters is not looked for');
      t.equal(words('the iya-sts service password'), 1,
              'the service\'s own name is always refused');
      t.equal(words('iyasts-service-password'), 1,
              'with or without its punctuation');
    });
}

// A RECORD THE STORE CANNOT READ IS REFUSED, AND NOTHING IS KEPT OF THAT. In a
// child process, whose register is given a read that fails.
function unreadableIsRefused(t) {
  log.debug("Entering unreadableIsRefused().");
  const program = function (root) {
    const realms = require(root + '/common/realms');
    const map = realms.map;
    let fail = false;
    realms.map = function (options) {
      const made = map.apply(realms, arguments);
      if (!options || options.persist !== 'admin_stats.tokens') {
        return made;
      }
      return new Proxy(made, { get: function (on, key) {
        if (key === 'getOrThrow') {
          return function (k) {
            if (fail) {
              throw new Error('the store is away');
            }
            return on.getOrThrow(k);
          };
        }
        const held = on[key];
        return typeof held === 'function' ? held.bind(on) : held;
      } });
    };
    const stats = require(root + '/common/admin_stats');
    stats.setEndedSessionCheck(function () {
      return false;
    });
    const out = [];
    const ask = function (away) {
      fail = away;
      out.push(stats.isRevoked('unread-1'));
    };
    ask(true);
    require(root + '/common/config').setOverride('authn.sessionsEndedBefore',
                                                 '5000');
    ask(true);
    out.push(stats.onRevokedList('unread-1'));
    ask(false);
    process.stdout.write('\nANSWER ' + out.join() + '\n');
    process.exit(0);
  };
  const ran = require('child_process').spawnSync(process.execPath,
    ['-e', '(' + program.toString() + ')(' + JSON.stringify(ROOT) + ')'],
    { encoding: 'utf8', cwd: ROOT,
      env: Object.assign({}, process.env, { LOG_LEVEL: 'fatal' }) });
  const said = (/^ANSWER (.*)$/m.exec(String(ran.stdout)) || [])[1];
  t.equal(said, 'false,true,false,false', 'a token whose record cannot be ' +
          'read is refused where every session was ended, is not put on the ' +
          'list, and is accepted once it can be read');
  if (!said) {
    t.log.error(String(ran.stderr).slice(-600));
  }
  log.debug("Leaving unreadableIsRefused().");
}

// ENDING EVERY SESSION ENDS THE TOKENS A SIGN-OUT WOULD (ASVS 5.0.0 7.4.1).
async function tokensEndWithEverySession(t, config, authn, actions) {
  log.debug("Entering tokensEndWithEverySession().");
  const stats = require(ROOT + '/common/admin_stats');
  const realms = require(ROOT + '/common/realms');
  const stamp = 'evs-' + process.pid + '-';
  const now = Math.floor(Date.now() / 1000);
  const issue = function (name, over) {
    log.debug("Entering issue().");
    const claims = Object.assign({ jti: stamp + name, typ: 'Bearer',
      client_id: 'evs-client', sub: 'evs-person', iat: now - 60,
      exp: now + 3600 }, over.claims);
    stats.recordJwt(claims, '', { username: 'evs-person',
      sessionId: over.session, setId: over.setId || '' });
    log.debug("Leaving issue().");
    return claims.jti;
  };
  await realms.run(realms.DEFAULT_REALM, async function () {
    const access = issue('access', { session: stamp + 's1' });
    const refresh = issue('refresh', { session: stamp + 's1',
      claims: { typ: 'Refresh' } });
    const offline = issue('offline', { session: stamp + 's1',
      claims: { typ: 'Refresh', scope: 'openid offline_access' } });
    const id = issue('id', { session: stamp + 's1', claims: { typ: 'ID' } });
    const machine = issue('machine', { session: '' });
    const all = [access, refresh, offline, id, machine];
    const gone = function () {
      return all.map(function (jti) {
        return stats.isRevoked(jti) ? 'y' : 'n';
      }).join('');
    };
    t.equal(all.map(function (jti) {
      const held = stats.tokenRecordOf(jti);
      return held ? String(held.sessionId || '-') : 'none';
    }).join(), [stamp + 's1', stamp + 's1', stamp + 's1', stamp + 's1', '-']
      .join(), 'the tokens are recorded with their session');
    t.equal(gone(), 'nnnnn', 'before the act none is refused');
    const settings = { 'global.mode': 'product',
                       'authn.sessionsEndedBefore': String(Date.now()) };
    await withSettings(config, settings, async function () {
      t.equal(gone(), 'yynnn', 'product: the instant alone refuses the access ' +
              'and refresh tokens of a session it ended, and not an offline ' +
              'one, an ID Token or a program\'s');
      const later = issue('later', { session: stamp + 's2',
        claims: { iat: Math.floor(Date.now() / 1000) + 5 } });
      t.equal(stats.isRevoked(later), false, 'nor one issued after it');
    });
    // A token of the instant's own second is judged by its session's start.
    // The instant is set to the end of that second, so `iat` never decides.
    const second = Math.floor(Date.now() / 1000);
    const sameSecond = issue('same-second', { session: stamp + 's3',
      claims: { iat: second } });
    const byId = authn.sessionById;
    const judged = function (startedAt) {
      log.debug("Entering judged().");
      const out = authn.Authn.prototype.endedWithEverySession.call({
        deps: { config: config, log: log,
                mode: { revokesAccessTokensAtSignOut: function () {
                  return true;
                } } },
        endsWithSession: function () {
          return true;
        },
        sessionById: function () {
          return startedAt ? { startedAt: startedAt } : null;
        }
      }, stats.tokenRecordOf(sameSecond));
      log.debug("Leaving judged().");
      return out;
    };
    await withSettings(config, { 'authn.sessionsEndedBefore':
      String(second * 1000 + 999) }, async function () {
      t.equal(typeof byId, 'function', 'the session is read by its id');
      t.equal([judged(second * 1000 + 998), judged(second * 1000 + 999),
               judged(0)].join(), 'true,false,true',
              'a token of the instant\'s own second goes by when its ' +
              'session started, and one whose session is gone has ended');
    });
    // A GRANT NOT REDEEMED YET is judged by when it was made.
    await withSettings(config, { 'authn.sessionsEndedBefore': '5000' },
                       async function () {
      t.equal([['s', 4999], ['s', 5000], ['s', undefined], ['', 4999]]
        .map(function (one) {
          return authn.grantEndedWithEverySession(one[0], one[1]);
        }).join(), 'true,false,true,false', 'a grant ends with the session ' +
              'it was made on, one that does not say when included');
    });
    t.equal(authn.grantEndedWithEverySession('s', 1), false,
            'and none does where the act was never used');
    // The status list asks the list alone, so building it reads no record.
    const status = require(ROOT + '/oauth-oidc/access_token_status');
    await withSettings(config, settings, async function () {
      const asked = status.AccessTokenStatus.defaultDeps().isRevoked;
      t.equal([asked(access), stats.isRevoked(access)].join(), 'false,true',
              'the status list is built from the list, not from the instant');
    });
    unreadableIsRefused(t);
    await withSettings(config, { 'global.mode': 'development',
      'authn.sessionsEndedBefore': String(Date.now()) }, async function () {
      t.equal(gone(), 'nynnn', 'development: an access token outlives it, as ' +
              'it outlives a sign-out');
    });
    t.equal(gone(), 'nnnnn', 'the instant put back, none is on the list');
    t.check(!!require(ROOT + '/logout/logout'),
            'the logout reader is loaded');
    await withSettings(config, { 'global.mode': 'product' },
                       async function () {
      const answer = await actions.sessionsAction({ action: 'end-all' },
                                                  { by: 'test' });
      t.check(answer && answer.ok === true &&
              stats.onRevokedList(access) && stats.onRevokedList(refresh) &&
              !stats.onRevokedList(offline) && !stats.onRevokedList(machine),
              'the act puts those tokens on the list other cells read, and ' +
              'no other', JSON.stringify(answer));
      const back = await actions.tokenAction({ action: 'restore',
                                               jti: access }, { by: 'test' });
      t.check(back && back.ok === false && stats.isRevoked(access),
              'and one of them cannot be restored', JSON.stringify(back));
      const other = issue('other-in-set', { session: '', setId: stamp + 'set',
        claims: { typ: 'ID' } });
      const ended = issue('ended-in-set', { session: stamp + 's1',
                                            setId: stamp + 'set' });
      stats.revoke(other, 'test');
      const held = stats.issuedSets().filter(function (one) {
        return one.members.some(function (member) {
          return String(member.jti || member.identifier || '') === ended;
        });
      })[0] || {};
      const set = await actions.tokenAction({ action: 'restore-set',
        set: held.setKey }, { by: 'test' });
      t.check(set && set.ok === false && stats.isRevoked(other) &&
              /every session/.test(JSON.stringify(set)),
              'nor can a set that holds one, and nothing in it is',
              JSON.stringify(set));
      config.clearOverride('authn.sessionsEndedBefore');
    });
    // THE DEFAULT REALM'S ACT REACHES EVERY REALM, a realm's own only its own.
    const made = realms.create({ id: 'evs-' + process.pid, name: 'evs' });
    t.check(made && made.ok, 'another realm', JSON.stringify(made));
    const there = realms.get('evs-' + process.pid);
    const actAsAdmin = function () {
      log.debug("Entering actAsAdmin().");
      log.debug("Leaving actAsAdmin().");
      return actions.sessionsAction({ action: 'end-all' },
                                    { by: 'a test', actor: 'evs-admin' });
    };
    const started = function (at) {
      log.debug("Entering started().");
      log.debug("Leaving started().");
      return authn.sessionEnded({ startedAt: at,
                                  expires: Date.now() + 60000 });
    };
    await withSettings(config, { 'global.mode': 'product' },
                       async function () {
      const ownBefore = Date.now();
      const one = await realms.run(there, actAsAdmin);
      t.check(one && one.ok && /this realm/.test(one.message),
              'a realm\'s act says it is that realm\'s', JSON.stringify(one));
      t.equal([realms.run(there, function () {
        return started(ownBefore - 1);
      }), started(ownBefore - 1)].join(), 'expired,',
              'it ends that realm\'s sessions and none of the default ' +
              'realm\'s');
      await new Promise(function (resolve) {
        setTimeout(resolve, 5);
      });
      const between = Date.now();
      const theirs = realms.run(there, function () {
        return issue('theirs', { session: stamp + 's9',
          claims: { iat: Math.floor(between / 1000) - 5 } });
      });
      await new Promise(function (resolve) {
        setTimeout(resolve, 5);
      });
      const all = await actAsAdmin();
      t.check(all && all.ok && /every realm/.test(all.message),
              'the default realm\'s act says it is every realm\'s',
              JSON.stringify(all));
      t.equal(realms.run(there, function () {
        return [started(between), stats.isRevoked(theirs),
                stats.onRevokedList(theirs)].join();
      }), 'expired,true,true', 'it ends a session and a token of a realm ' +
              'that had ended its own before, and puts the token on that ' +
              'realm\'s list');
      t.equal(realms.run(there, function () {
        return require(ROOT + '/common/audit').list()
          .filter(function (row) {
            return /every sign-on session in every realm/.test(row.summary);
          }).map(function (row) {
            return row.actor;
          }).join();
      }), 'evs-admin', 'and that realm\'s audit log says so, and by whom');
      t.equal(started(Date.now() + 5000), '', 'a later session is live');
    });
    config.clearOverride('authn.sessionsEndedBefore');
    realms.remove('evs-' + process.pid);
  });
  log.debug("Leaving tokensEndWithEverySession().");
}

// The console's button names every realm where the act reaches every realm.
function theButtonSaysWhatItReaches(t) {
  log.debug("Entering theButtonSaysWhatItReaches().");
  const kit = require(ROOT + '/admin-ui/web_kit');
  const page = require(ROOT + '/logout/web_sessions');
  const listBody = page.listBody;
  page.listBody = function () {
    return '';
  };
  try {
    const drawn = [true, false].map(function (everyRealm) {
      const ctx = kit.context({}, true);
      ctx.everyRealm = everyRealm;
      return page.body(ctx, { installed: true });
    });
    t.check(/End every session in every realm</.test(drawn[0]) &&
            /End every session in this realm</.test(drawn[1]),
            'the button says every realm in the default one, and this ' +
            'realm elsewhere', drawn.join('\n'));
  } finally {
    page.listBody = listBody;
  }
  log.debug("Leaving theButtonSaysWhatItReaches().");
}

module.exports = {
  name: 'asvs_identity_rules',
  describe: 'evidence to clear a second factor, and context-specific words',
  run: run
};
