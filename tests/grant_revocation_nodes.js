// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: grant_revocation_nodes.js
//
// ===========================================================================
// A REVOKED OAUTH GRANT STAYS REVOKED ON EVERY NODE, WITH THE TOKENS MINTED
// UNDER IT (#1590).
//
// A revoked grant stays as a mark, and the copies of two nodes are merged
// (`GrantManagement.mergeGrants()`).
//
//   A  the merge: the same from either side, settled after one, a revocation
//      final, the later generation and the later expiry otherwise
//   B  the mark outlives the longest token a client can be given
//   C  a refresh here, behind a revocation at the other node: the grant stays
//      revoked, its refresh token is refused and its access token is revoked
//   D  a token another node minted while the grant was revoked here: revoked
//      as soon as its row arrives, and listed at the job's next run, by no
//      node's clock, however late it arrives, and while it is inside the
//      clock skew past its exp
//   E  ONLY A REVOCATION REVOKES: a token whose grant has not arrived here,
//      and one whose grant expired and was purged, are not revoked
//   F  an older build, which knows no mark, refuses the grant and cannot
//      undo the revocation here
//   G  a merge of the grant whose tokens were minted while it was revoked
//   I  a revocation that arrives while an operation here is open, which is
//      then rolled back
//   H  CONCURRENCY: twenty grants refreshed here while each is revoked
//   J  a token of a revoked grant is not restored, by the console or by
//      `restore()` itself, and stays on the list every other cell reads;
//      nor in a cell that cannot see the grant, alone or in a set, by what
//      the revocation itself recorded, which two nodes' revocations of one
//      token, written at once, keep in either order
//
// The same over HTTP at two nodes needs a database.
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'grant_revocation_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'oauth2.grants';
const ISSUED = 'oauth2.grantIssued';
const ASSERTIONS = 21;
const DAY_S = 86400;

function text(row) {
  log.debug("Entering text().");
  log.debug("Leaving text().");
  return JSON.stringify(Object.entries(row).sort());
}

function sectionA(t, merge) {
  log.debug("Entering sectionA().");
  const row = function (fields) {
    return Object.assign({ id: 'g', gen: 1, clientId: 'app', sub: 's',
                           scope: 'openid', updatedAt: 1, expiresAt: 100 },
                         fields);
  };
  const mark = function (fields) {
    return Object.assign({ id: 'g', ended: 50, client: 'app', clientId: '',
                           gen: 0, expiresAt: 900 }, fields);
  };
  const copies = [row({}), row({ expiresAt: 200 }),
    row({ gen: 2, scope: 'openid email', updatedAt: 5 }),
    row({ gen: 2, scope: 'openid phone', updatedAt: 6 }),
    row({ gen: 2, scope: 'openid address', updatedAt: 6 }),
    mark({}), mark({ ended: 60 }), mark({ swept: true })];
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      if (text(merge(b, a)) !== text(ab) || text(merge(ab, a)) !== text(ab) ||
          text(merge(b, ab)) !== text(ab) || ab === a || ab === b ||
          !!ab.ended !== !!(a.ended || b.ended) ||
          ab.gen !== (ab.ended ? 0 : Math.max(a.gen, b.gen)) ||
          ab.expiresAt !== Math.max(a.expiresAt, b.expiresAt)) {
        bad.push(i + '/' + j);
      }
    });
  });
  t.check(!bad.length, 'A. the merge is the same from either side, settled ' +
          'after one, and a revocation is never undone', bad.join(' '));
  log.debug("Leaving sectionA().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const grants = require('../oauth-oidc/grant_management');
  const stats = require('../common/admin_stats');
  const config = require('../common/config');
  const properties = require('../oauth-oidc/properties');
  sectionA(t, grants.GrantManagement.mergeGrants);

  // B.
  const longest = ['oauth2.accessTokenTtlS', 'oauth2.refreshTokenTtlS']
    .map(function (key) { return Number(config.describeKeys([key])[0].max); });
  t.check(longest.every(function (max) {
    return max > 0 && properties.ENDED_GRANT_KEEP_S >= max + DAY_S;
  }), 'B. a revoked grant\'s mark is kept longer than the longest access or ' +
          'refresh token a setting allows, by a day at least',
          properties.ENDED_GRANT_KEEP_S + ' against ' + longest.join(', '));

  const nowS = function () { return Math.floor(Date.now() / 1000); };
  let made = 0;
  const issue = function (id, kind) {
    made += 1;
    const jti = kind + '-' + made;
    grants.noteIssued(id, 1, jti, kind, nowS() + 3600);
    return jti;
  };
  const plan = function (id) {
    return { action: 'create', id: id, gen: 1, clientId: 'app', sub: 's',
             scope: 'openid', createdAt: Date.now() };
  };
  const grant = async function () {
    made += 1;
    const id = 'grant-' + made;
    const first = issue(id, 'access_token');
    grants.apply(plan(id));
    await node.minted.flush();
    return { id: id, first: first };
  };
  // What a refresh does once its tokens are minted.
  const refresh = function (id) {
    const jti = issue(id, 'access_token');
    grants.extend(id, nowS() + 7200 + made);
    return jti;
  };
  const mark = function (id) {
    return { id: id, ended: Date.now(), client: 'app', clientId: '', gen: 0,
             expiresAt: nowS() + properties.ENDED_GRANT_KEEP_S };
  };

  // C.
  const one = await grant();
  node.write(HANDLE, one.id, mark(one.id));
  const behind = refresh(one.id);
  const early = stats.isRevoked(behind);
  await node.minted.flush();
  t.check(!early && node.stored(HANDLE, one.id).ended > 0 &&
          node.stored(HANDLE, one.id).clientId === '',
          'C. a refresh here does not undo a revocation at the other node');
  t.check(grants.current(one.id) === null &&
          (grants.refreshRefusal(one.id, 1, 'app') || {}).code ===
            'STS-OAUTH-0670' && stats.isRevoked(behind) &&
          stats.isRevoked(one.first),
          'C. and once it is heard of here the refresh token is refused and ' +
          'every access token under the grant is revoked');

  // D.
  const two = await grant();
  const done = grants.revoke(two.id, 'ann', 'client');
  await node.minted.flush();
  const seen = issue('elsewhere', 'access_token');
  await node.minted.flush();
  const late = Object.assign(node.stored(ISSUED, seen), { grant: two.id });
  node.write(ISSUED, seen, late);
  const unheard = stats.isRevoked(seen);
  const written = stats.revokedCount();
  await node.arrives(ISSUED, seen);
  t.check(done.ok && !unheard && stats.isRevoked(seen) &&
          stats.revokedCount() === written,
          'D. a token another node minted meanwhile is revoked as soon as ' +
          'its row arrives, with nothing written');
  const swept = await grants.sweepEnded();
  const again = await grants.sweepEnded();
  // Three: this one, and C's two, whose revocation arrived from the other
  // node and which only their grant's mark refused until now.
  t.check(/^3 late/.test(swept.summary) && /^0 late/.test(again.summary) &&
          stats.onRevokedList(seen) && stats.onRevokedList(one.first) &&
          stats.revokedCount() === written + 3,
          'D. and the job lists it at its next run, whatever anybody\'s ' +
          'clock says, and once', [swept, again].map(function (r) {
            return r.summary;
          }).join(' | '));
  const after = issue('elsewhere', 'access_token');
  await node.minted.flush();
  node.write(ISSUED, after, Object.assign(node.stored(ISSUED, after),
                                          { grant: two.id }));
  await node.arrives(ISSUED, after);
  const ahead = await grant();
  grants.revoke(ahead.id, 'ann', 'client');
  await node.minted.flush();
  const marked = node.stored(HANDLE, ahead.id);
  node.write(HANDLE, ahead.id, Object.assign(marked, { ended: Date.now() +
                                                        3600000 }));
  await node.arrives(HANDLE, ahead.id);
  const behindIt = issue('elsewhere', 'access_token');
  await node.minted.flush();
  node.write(ISSUED, behindIt, Object.assign(node.stored(ISSUED, behindIt),
                                             { grant: ahead.id }));
  await node.arrives(ISSUED, behindIt);
  const later = await grants.sweepEnded();
  t.check(/^2 late/.test(later.summary) && stats.onRevokedList(after) &&
          stats.onRevokedList(behindIt),
          'D. a row that arrives after a run is listed at the next, and so ' +
          'is one under a revocation dated ahead by its node\'s clock',
          later.summary);
  // A token in its last moments is still accepted for the clock skew past
  // its `exp`, so the job lists it; one past the skew as well is not.
  const skewS = Number(config.value('oauth2.clockSkewS'));
  const ending = function (expS) {
    const jti = issue('elsewhere', 'access_token');
    return { jti: jti, expS: expS };
  };
  const dying = [ending(nowS() - Math.min(5, skewS)),
                 ending(nowS() - skewS - 120)];
  await node.minted.flush();
  for (const one of dying) {
    node.write(ISSUED, one.jti, Object.assign(node.stored(ISSUED, one.jti),
      { grant: two.id, exp: one.expS, forget: Date.now() + 3600000 }));
    await node.arrives(ISSUED, one.jti);
  }
  const lastMoments = await grants.sweepEnded();
  t.check(skewS > 5 && /^1 late/.test(lastMoments.summary) &&
          stats.onRevokedList(dying[0].jti) &&
          !stats.onRevokedList(dying[1].jti),
          'D. a token past its exp but inside the clock skew is listed, and ' +
          'one past the skew too is not', lastMoments.summary + ', skew ' +
          skewS);
  const known = issue(two.id, 'access_token');
  t.check(stats.onRevokedList(known),
          'D. a token recorded here under a grant known to be revoked is ' +
          'listed at once');

  await node.minted.flush();
  // What a node on 1.1.0 makes of the mark: one row of its list of grants,
  // with `resourceOf()` as it was there, every member of the type that
  // answer is held to.
  const ended = node.stored(HANDLE, two.id);
  const shown = JSON.parse(JSON.stringify(Object.assign({
    grantId: ended.id, clientId: ended.clientId, subject: ended.sub,
    generation: ended.gen, tokens: 0 }, grants.resourceOf(ended))));
  t.check(ended.ended > 0 && [shown.created_at, shown.last_updated,
    shown.expires_at, shown.generation].every(Number.isInteger) &&
    typeof shown.clientId === 'string' &&
    !/null/.test(JSON.stringify(shown)), 'D. and a node on 1.1.0 can list ' +
          'the mark it leaves', JSON.stringify(shown));

  // E.
  const orphan = issue('not-here-yet', 'access_token');
  t.check(!stats.isRevoked(orphan),
          'E. a token whose grant has not arrived here is not revoked');
  const old = await grant();
  node.write(HANDLE, old.id, Object.assign(node.stored(HANDLE, old.id),
                                           { expiresAt: 1 }));
  // The merge keeps the later expiry, so the row is read as at a start.
  const realms = require('../common/realms');
  realms.handleFor(HANDLE).restore('default', old.id,
                                   node.stored(HANDLE, old.id));
  await grants.purge();
  t.check(grants.current(old.id) === null && !stats.isRevoked(old.first),
          'E. nor is one whose grant expired and was purged');

  // F.
  const four = await grant();
  const before = node.stored(HANDLE, four.id);
  grants.revoke(four.id, 'ann', 'client');
  await node.minted.flush();
  const row = node.stored(HANDLE, four.id);
  t.check(row.clientId !== before.clientId && row.gen !== before.gen &&
          row.sub === undefined && row.scope === undefined,
          'F. an older build, which compares the client and the generation, ' +
          'refuses the mark, and the mark names nobody');
  node.write(HANDLE, four.id, Object.assign({}, before,
                                            { expiresAt: nowS() + 9000 }));
  await node.arrives(HANDLE, four.id);
  t.check(grants.current(four.id) === null && stats.isRevoked(four.first) &&
          grants.list('', { bare: true }).every(function (r) {
            return r.grantId !== four.id;
          }), 'F. its own whole copy does not undo the revocation here, and ' +
          'no list shows the grant');

  // G.
  const five = await grant();
  grants.revoke(five.id, 'ann', 'client');
  const merged = issue(five.id, 'access_token');
  t.check(grants.apply(Object.assign(plan(five.id), { action: 'merge',
                                                      gen: 2 })) === null &&
          grants.current(five.id) === null && stats.isRevoked(merged),
          'G. a merge whose tokens were minted while the grant was revoked ' +
          'does not bring it back, and its tokens are revoked');

  // I.
  const scope = require('../persistence/write_scope');
  const six = await grant();
  const unit = scope.begin('a refresh that fails', null);
  scope.run(unit, function () {
    refresh(six.id);
  });
  node.write(HANDLE, six.id, mark(six.id));
  await node.arrives(HANDLE, six.id);
  scope.end(unit, 'abort', 'the test');
  t.check(grants.current(six.id) === null && stats.isRevoked(six.first),
          'I. a revocation that arrived stands when a refresh here is rolled ' +
          'back, before any save');

  // J.
  const actions = require('../admin-core/admin_actions');
  const errorCodes = require('../common/error_codes');
  const seven = await grant();
  stats.revoke(seven.first, 'the test');
  grants.revoke(seven.id, 'ann', 'client');
  await node.minted.flush();
  const listed = stats.revokedCount();
  // `/admin/logout`'s restore-token asks the same as this one, and needs the
  // logout module this child does not load; `restore()` itself refuses too.
  const asked = [actions.tokenAction({ action: 'restore',
                                      target: seven.first })];
  t.check(asked.every(function (a) {
    return a.ok === false && errorCodes.codeOf(a) === 'STS-ADMIN-1132';
  }) && !stats.restore(seven.first) && stats.isRevoked(seven.first) &&
          stats.revokedCount() === listed,
          'J. a token of a revoked grant is not restored, and stays on the ' +
          'list another cell reads', JSON.stringify(asked));
  // ANOTHER CELL: grants are the cell's and the list is global, so there
  // the grant's mark is not to be found. What the revocation recorded is.
  stats.setEndedGrantCheck(function () { return null; });
  stats.revoke(seven.first, 'the test, again');
  const elsewhere = actions.tokenAction({ action: 'restore',
                                          target: seven.first });
  const realIssuedSet = stats.issuedSetByKey;
  stats.issuedSetByKey = function () {
    return { kinds: ['access_token'], members: [
      { revocable: true, revocationReach: 'jti', jti: seven.first }] };
  };
  let wholeSet;
  try {
    wholeSet = actions.tokenAction({ action: 'restore-set', set: 'seven' },
                                   true);
  } finally {
    stats.issuedSetByKey = realIssuedSet;
  }
  const restoredThere = stats.restore(seven.first);
  stats.setEndedGrantCheck(grants.GrantManagement.endedGrantOf);
  t.check(elsewhere.ok === false &&
          errorCodes.codeOf(elsewhere) === 'STS-ADMIN-1132' &&
          wholeSet.ok === false &&
          errorCodes.codeOf(wholeSet) === 'STS-ADMIN-1132' &&
          !restoredThere && stats.onRevokedList(seven.first),
          'J. in a cell that cannot see the grant it is not restored either, ' +
          'alone or in a set, by what the revocation recorded, which a later ' +
          'revocation of it keeps', JSON.stringify([elsewhere, wholeSet]));
  // TWO REVOCATIONS OF ONE TOKEN AT ONCE: a grant's (flagged) and an
  // administrator's (plain), each written before its node heard of the
  // other, in either order.
  const REVOKED = 'admin_stats.revokedJtis';
  const forms = [true, { exp: 0 }, { exp: 70 }, { exp: 90 },
                 { exp: 70, byGrant: true }, { exp: 90, byGrant: true }];
  const unsettled = [];
  forms.forEach(function (a, i) {
    forms.forEach(function (b, j) {
      const ab = stats.mergeRevocations(a, b);
      const text = JSON.stringify;
      if (text(ab) !== text(stats.mergeRevocations(b, a)) ||
          text(stats.mergeRevocations(ab, a)) !== text(ab) ||
          !!ab.byGrant !== !!((a && a.byGrant) || (b && b.byGrant))) {
        unsettled.push(i + '/' + j);
      }
    });
  });
  const firstThere = issue('elsewhere', 'access_token');
  stats.revoke(firstThere, 'the test');
  await node.minted.flush();
  node.write(REVOKED, firstThere, { exp: nowS() + 3600, byGrant: true });
  stats.revoke(firstThere, 'an administrator');
  await node.minted.flush();
  const firstHere = issue('elsewhere', 'access_token');
  stats.revoke(firstHere, 'the grant', null, nowS() + 3600, true);
  await node.minted.flush();
  node.write(REVOKED, firstHere, { exp: nowS() + 3600 });
  await node.arrives(REVOKED, firstHere);
  stats.setEndedGrantCheck(function () { return null; });
  const keptThere = node.stored(REVOKED, firstThere).byGrant === true;
  const keptHere = stats.revokedByGrant(firstHere);
  stats.setEndedGrantCheck(grants.GrantManagement.endedGrantOf);
  t.check(!unsettled.length && keptThere && keptHere,
          'J. a grant\'s revocation and an administrator\'s of one token at ' +
          'two nodes keep the grant\'s mark in either order: in the store ' +
          'after this node\'s flush, and here after the other\'s row ' +
          'arrives', unsettled.join(' ') + ' ' + keptThere + ' ' + keptHere);
  const kept = await grant();
  stats.revoke(kept.first, 'the test');
  const control = actions.tokenAction({ action: 'restore',
                                        target: kept.first });
  t.check(control.ok === true && !stats.isRevoked(kept.first),
          'J. control: a token of a live grant is restored',
          JSON.stringify(control));

  // H.
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    many.push(await grant());
  }
  await Promise.all(many.map(async function (g, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    g.tokens = [refresh(g.id)];
    const flushed = i % 2 ? node.minted.flush() : null;
    node.write(HANDLE, g.id, mark(g.id));
    g.tokens.push(refresh(g.id));
    await flushed;
    await (i % 4 ? node.minted.flush() : node.arrives(HANDLE, g.id));
  }));
  await node.minted.flush();
  const back = many.filter(function (g) {
    return !node.stored(HANDLE, g.id).ended || grants.current(g.id) ||
           !g.tokens.every(stats.isRevoked);
  });
  t.check(!back.length, 'H. of twenty refreshed here while the other node ' +
          'revokes them, none comes back and none of its tokens is accepted',
          back.length + ' came back');
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'grant_revocation_nodes',
  describe: 'a revoked OAuth grant stays revoked on every node, with the ' +
            'tokens minted under it (#1590)',
  run: run
};
