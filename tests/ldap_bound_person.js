// SPDX-FileCopyrightText: Copyright (c) 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
// ===========================================================================
// AN LDAP CONNECTION BELONGS TO THE PERSON WHO BOUND IT.
//
//   1. a change that needs Admin Write is made over an administrator's own
//      connection and refused over anybody else's (the control);
//   2. a person renamed while connected is still themselves: listed by the
//      name they have now, with the rights they have now, and ended by a
//      sign-out under that name;
//   3. somebody else given the name they had, an administrator here, lends
//      the connection nothing: it is nobody's, for a write and in the list,
//      and a sign-out of the new holder leaves it alone;
//   4. a person deleted and their name given to somebody else: the same;
//   5. the connection of the new holder is their own throughout;
//   6. the lists a request worker and another node hold say the same of a
//      connection published before the rename;
//   7. while the directory cannot be read an operation is asked to come back,
//      and a sign-out fails and is done when it is asked again, never "there
//      was nothing to end";
//   8. an operation a request worker runs is asked by whom the bind named;
//   9. a bind another cell verified is the person's it verified, whoever has
//      the name here then or later.
//
// A child process: the stack and the listeners are process state.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'ldap_bound_person',
  level: process.env.LOG_LEVEL || 'info' });

// Runs in the child. Stringified, so it may use nothing from this file's scope.
async function child() {
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const ROOT = process.env.LBP_ROOT;
  try {
    const channel = require(ROOT + '/common/cell_channel');
    const registers = channel.registerOp;
    let home = null;
    channel.registerOp = function (name, act) {
      home = name === 'ldap-bind' ? act : home;
      return registers.apply(channel, arguments);
    };
    require(ROOT + '/common/protocol_stack');
    const directory = require(ROOT + '/ldap/ldap_server');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const ldapjs = require(ROOT + '/node_modules/ldapjs');
    const realms = require(ROOT + '/common/realms');
    const errorCodes = require(ROOT + '/common/error_codes');
    // Every line asks for a role of whoever writes, as product does.
    require(ROOT + '/common/mode').authorizesDirectoryWrites = function () {
      return true;
    };
    await require(ROOT + '/common/keystore').start();
    const ready = await directory.listen().whenReady;

    const make = function (name, admin) {
      directory.createUser(name, { invent: false });
      if (admin) {
        rbac.grant(name, 'write', { via: 'test', actor: 'test' });
      }
      return String(directory.existingUserEntry(name).dn);
    };
    const connect = async function (dn) {
      const client = ldapjs.createClient({
        url: 'ldap://127.0.0.1:' + ready.port, reconnect: false });
      const one = { closed: false };
      client.on('error', function () {
        one.closed = true;
      });
      client.on('close', function () {
        one.closed = true;
      });
      one.call = function (method) {
        const args = Array.prototype.slice.call(arguments, 1);
        return new Promise(function (resolve) {
          setTimeout(resolve, 5000, 'no answer').unref();
          args.push(function (e) {
            resolve(e ? String(e.name || e.message) : 'done');
          });
          client[method].apply(client, args);
        });
      };
      one.end = function () {
        client.destroy();
      };
      const bound = await one.call('bind', dn, 'any-password');
      if (bound !== 'done') {
        throw new Error('no bind as ' + dn + ': ' + bound);
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, 50);
      });
      return one;
    };
    // A rename is a change of a protected field, so it asks for Admin Write.
    let turn = 0;
    const mayAdminister = async function (one, before) {
      turn += 1;
      const from = make('lbp-target-' + turn);
      if (before) {
        before();
      }
      const said = await one.call('modifyDN', from, 'uid=lbp-moved-' + turn);
      const moved = !!directory.existingUserEntry('lbp-moved-' + turn);
      return moved === (said === 'done') ? said : 'said ' + said +
        ' and moved: ' + moved;
    };
    const keys = function () {
      return directory.boundConnections().map(function (row) {
        return row.key;
      }).filter(Boolean).sort().join();
    };
    const settle = function () {
      return new Promise(function (resolve) {
        setTimeout(resolve, 100);
      });
    };

    // --- 1.
    const op = await connect(make('lbp-op', true));
    const plain = await connect(make('lbp-plain'));
    note(await mayAdminister(op) === 'done',
         '1. an administrator\'s connection may rename somebody');
    let said = await mayAdminister(plain);
    note(/InsufficientAccess/.test(said),
         '1. and an ordinary person\'s may not', said);
    const rename = async function (name, to) {
      const done = await op.call('modifyDN',
        String(directory.existingUserEntry(name).dn), 'uid=' + to);
      if (done !== 'done') {
        throw new Error('no rename of ' + name + ': ' + done);
      }
    };

    // --- 2.
    make('lbp-second', true);
    const second = await connect(directory.existingUserEntry('lbp-second').dn);
    await rename('lbp-second', 'lbp-second-now');
    note(keys() === 'lbp-op,lbp-plain,lbp-second-now',
         '2. a renamed person\'s connection is listed by their name now',
         keys());
    said = await mayAdminister(second);
    note(said === 'done', '2. and they may still do what they could', said);
    let ended = directory.dropConnectionsFor('lbp-second-now');
    await settle();
    note(ended.length === 1 && second.closed,
         '2. and a sign-out by that name ends it', ended.length);

    // --- 3.
    await rename('lbp-plain', 'lbp-plain-now');
    const heir = await connect(make('lbp-plain', true));
    note(await mayAdminister(heir) === 'done',
         '3. somebody new has the old name and is an administrator');
    said = await mayAdminister(plain);
    note(/InsufficientAccess/.test(said),
         '3. the connection its first holder bound is still not one', said);
    note(keys() === 'lbp-op,lbp-plain,lbp-plain-now',
         '3. each is listed as their own', keys());
    ended = directory.dropConnectionsFor('lbp-plain');
    await settle();
    note(ended.length === 1 && heir.closed && !plain.closed,
         '3. a sign-out of the new holder ends theirs alone', ended.length);

    // --- 4. The entry alone is removed, as a write that ends nothing would.
    const gone = await connect(make('lbp-gone'));
    note(await op.call('del', directory.existingUserEntry('lbp-gone').dn) ===
         'done' && !directory.existingUserEntry('lbp-gone'),
         '4. a person is deleted');
    const next = await connect(make('lbp-gone', true));
    if (!gone.closed) {
      said = await mayAdminister(gone);
      note(/InsufficientAccess/.test(said), '4. what is left of their ' +
           'connection is not the next holder\'s', said);
      note(keys() === 'lbp-gone,lbp-op,lbp-plain-now',
           '4. and is listed as nobody\'s', keys());
    } else {
      note(true, '4. their connection ended with them');
    }

    // --- 5.
    note(await mayAdminister(next) === 'done' &&
         await mayAdminister(op) === 'done',
         '5. the new holder\'s own connection, and an administrator\'s, ' +
         'work as before');

    // --- 7. The store does not say, once, who a connection is bound as.
    const silentOnce = function () {
      const enters = realms.run;
      realms.run = function () {
        if (!/boundAsNow/.test(new Error().stack)) {
          return enters.apply(realms, arguments);
        }
        realms.run = enters;
        throw errorCodes.mark(new Error('no answer'), 'STS-LDAP-0130');
      };
    };
    const calm = await connect(make('lbp-calm', true));
    said = await mayAdminister(calm, silentOnce);
    note(/Unavailable/.test(said), '7. an operation while who asks cannot ' +
         'be read is asked to come back', said);
    note(await mayAdminister(calm) === 'done', '7. and is done when it does');
    const signOut = function () {
      try {
        return 'ended ' + directory.dropConnectionsFor('lbp-calm').length;
      } catch (e) {
        return 'failed' + (e.message === 'no answer' ? '' : e.message);
      }
    };
    silentOnce();
    said = signOut();
    await settle();
    note(said === 'failed' && !calm.closed, '7. a sign-out that cannot read ' +
         'who is connected says it failed', said);
    said = signOut();
    await settle();
    note(said === 'ended 1' && calm.closed, '7. and ends the connection ' +
         'when it is asked again', said);

    // --- 8.
    const asks = make('lbp-asks', true);
    const uuid = String(directory.existingUserEntry('lbp-asks')
      .attributes.entryuuid);
    const dispatched = async function (boundUuid) {
      const from = make('lbp-worker');
      const answer = await directory.performOperation('modifyDN', { dn: from,
        boundDn: asks, boundUuid: boundUuid, channel: 'ldap',
        newRdn: 'uid=lbp-worked', newSuperior: '', deleteOldRdn: true });
      const moved = !!directory.existingUserEntry('lbp-worked');
      return (moved ? 'moved ' : 'kept ') + JSON.stringify(answer);
    };
    said = await dispatched('00000000-0000-4000-8000-000000000000');
    note(/^kept/.test(said) && /InsufficientAccess/.test(said),
         '8. a worker does not take a name\'s holder for whoever bound it',
         said);
    said = await dispatched(uuid);
    note(/^moved/.test(said), '8. and does what the one who bound it may ' +
         '(the control)', said);

    // --- 9. Cell "b" verifies the password, and says whose it is.
    const cells = require(ROOT + '/common/cells');
    const routing = require(ROOT + '/common/cell_routing');
    const uuidOf = function (name) {
      return String(directory.existingUserEntry(name).attributes.entryuuid);
    };
    const bindElsewhere = async function (dn, whose) {
      const was = [cells.isMulti, cells.get, routing.homeOf, channel.call];
      cells.isMulti = function () {
        return true;
      };
      cells.get = function (id) {
        return { id: id };
      };
      routing.homeOf = async function () {
        return 'b';
      };
      channel.call = async function () {
        return { ok: true, reason: 'verified', uuid: whose };
      };
      try {
        return await connect(dn);
      } finally {
        cells.isMulti = was[0];
        cells.get = was[1];
        routing.homeOf = was[2];
        channel.call = was[3];
      }
    };
    const answer = home({ realm: '', dn: String(directory
      .existingUserEntry('lbp-op').dn), password: 'x' }, { peer: 'b' });
    note(answer.ok && answer.uuid === uuidOf('lbp-op'), '9. a cell that ' +
         'verifies a password for another says whose it is',
         JSON.stringify(answer));
    const base = String(directory.existingUserEntry('lbp-op').dn)
      .replace(/^[^,]+/, '');
    const theirs = '11111111-1111-4111-8111-111111111111';
    const guest = await bindElsewhere('uid=lbp-guest' + base, theirs);
    make('lbp-guest', true);
    said = await mayAdminister(guest);
    note(/InsufficientAccess/.test(said), '9. somebody not held here lends ' +
         'nothing from whoever arrives with their name', said);
    ended = directory.dropConnectionsFor('lbp-guest');
    await settle();
    note(!ended.length && !guest.closed, '9. whose sign-out leaves them ' +
         'alone', ended.length);
    guest.end();
    make('lbp-copy', true);
    const copy = directory.existingUserEntry('lbp-copy');
    copy.origin = 'projection of a person homed in cell b';
    const owner = await bindElsewhere(String(copy.dn), uuidOf('lbp-copy'));
    said = await mayAdminister(owner);
    note(said === 'done', '9. somebody held here has what is theirs (the ' +
         'control)', said);
    owner.end();
    const newer = await bindElsewhere(String(copy.dn), theirs);
    said = await mayAdminister(newer);
    note(/InsufficientAccess/.test(said), '9. and whoever has the name at ' +
         'home now does not', said);
    newer.end();
    await settle();

    // --- 6. Last: this process answers out of the mirror from here on.
    const late = await connect(make('lbp-late'));
    const rows = directory.connectionSnapshot();
    await rename('lbp-late', 'lbp-late-now');
    make('lbp-late', true);
    directory.setConnectionMirror(rows);
    note(keys() === 'lbp-gone,lbp-late-now,lbp-op,lbp-plain-now',
         '6. a list taken before a rename says who they are now', keys());
    late.end();
  } catch (e) {
    note(false, 'the child finished', (e && e.stack) || e);
  }
  require('fs').writeFileSync(process.env.LBP_OUT, JSON.stringify(findings));
  process.exit(0);
}

async function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ldap-bound-'));
  const out = path.join(dir, 'findings.json');
  const env = Object.assign({}, process.env, { LBP_OUT: out,
    LBP_ROOT: path.join(__dirname, '..'), LDAP_PORT: '0', LDAPS_PORT: '0',
    STS_HTTPS: 'false', LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' });
  delete env.CONFIG_FILE;
  const said = await new Promise(function (resolve) {
    childProcess.execFile(process.execPath,
      ['-e', '(' + child.toString() + ')()'],
      { env: env, timeout: 180000, maxBuffer: 1 << 26 },
      function (e, stdout, stderr) {
        resolve(String((e && e.message) || '').slice(0, 300) +
                String(stderr).slice(-600));
      });
  });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  t.check(findings.length > 0, 'the child reported', said);
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'ldap_bound_person',
  describe: 'an LDAP connection is its own person\'s after a rename, and ' +
            'never the next holder\'s of the name they had',
  run: run
};
