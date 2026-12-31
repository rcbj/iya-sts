// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/client_id_name_claim.js
//
// ===========================================================================
// A CLIENT REGISTERED FROM ITS METADATA DOCUMENT CLAIMS ITS NAME (#3618).
//
// Its client_id is a name of an application like any other (#3586), so where
// several processes write one store the registration holds the claim on it
// (`ldap/directory_create_claims.ts`) while it writes.
//
//   1. At once, in one process: the document of a URL is registered while
//      /admin-api gives that URL to another application, and one has it.
//   2. While another writer holds the name the registration waits, and once
//      that one has written it, nothing is registered.
//   3. A claim that is refused is a 503 the client may repeat. Nothing of it
//      is kept, for a new client and for one that is registered already.
//   4. The claim is given back when `register()` refuses, when it throws and
//      when it succeeds. A document that says what it said claims nothing.
//   5. The same for an administrator registering a client from its document.
//   6. Every door that takes both claims takes the document's first and
//      gives it back last.
//   7. At once, in two processes on one store: each name goes to one.
//
// WHY IN PROCESS (tests/CLAUDE.md's first question): a claim another writer
// holds, a register that throws and a race between two processes on one name
// cannot be arranged over HTTP. The claims are an active-active store's,
// decided in memory; in 7 the parent is the store. No document is fetched:
// the fetch is a stand-in, and `client_id_metadata.js` has the real one.
// ===========================================================================

const nodeCrypto = require('crypto');
const childProcess = require('child_process');
const kit = require('./tools/agent_authz_world');
const { ownProcess } = require('./tools/own_process');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'client_id_name_claim', level: process.env.LOG_LEVEL || 'info' });

const ROLE_VAR = 'STS_CINC_ROLE';
const ORIGIN = 'https://cinc.example';
const TRY_AGAIN = 'STS-OAUTH-1114';
const CLASH = 'STS-AGENT-1030';
const LDAP_OPERATIONS_ERROR = 1;
const RACES = 8;
const FIRST = ['document', 'administrator'];
const HELD_MS = 200;
const TWO_PROCESSES_MS = 90000;

function hex() {
  log.debug('Entering hex().');
  log.debug('Leaving hex().');
  return nodeCrypto.randomBytes(4).toString('hex');
}

function pause(ms) {
  log.debug('Entering pause().');
  log.debug('Leaving pause().');
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function doors() {
  log.debug('Entering doors().');
  log.debug('Leaving doors().');
  return require('./agent_application_names');
}

// The claims every door asks for, by an instance whose store is a double.
// `over` replaces what it depends on. `events` is what was claimed and given
// back, in order, the documents' claims (`registration_lock.ts`) included.
function claimed(over) {
  log.debug('Entering claimed().');
  const claims = require('../ldap/directory_create_claims');
  const Lock = require('../common/registration_lock');
  const DCC = claims.DirectoryCreateClaims;
  const double = new DCC(Object.assign(DCC.defaultDeps(), {
    isActiveActive: function () {
      return true;
    },
    clusterMode: function () {
      return 'active-active';
    },
    loadPersistence: function () {
      return { clusterStore: function () {
        return {};
      }, syncNow: function () {
        return Promise.resolve();
      }, flushWhenReleased: function () {
        return Promise.resolve({});
      } };
    }
  }, over || {}));
  const real = { active: claims.active, claim: claims.claim,
                 acquire: Lock.acquire, release: Lock.release };
  const events = [];
  claims.active = function () {
    return double.active();
  };
  claims.claim = async function (spec) {
    const held = await double.claim(spec);
    if (!held.ok || !(spec.applicationNames || []).length) {
      return held;
    }
    events.push('name');
    let back = false;
    return Object.assign({}, held, { settle: function (succeeded) {
      if (!back) {
        back = true;
        events.push('name back');
      }
      return held.settle(succeeded);
    } });
  };
  Lock.acquire = async function (name, scope) {
    const lock = await real.acquire.call(Lock, name, scope);
    if (lock.ok && scope === 'oauth2.client-id-metadata') {
      events.push('document');
      lock.ofDocument = true;
    }
    return lock;
  };
  Lock.release = function (lock) {
    if (lock && lock.ofDocument) {
      events.push('document back');
    }
    return real.release.call(Lock, lock);
  };
  log.debug('Leaving claimed().');
  return { double: double, events: events, restore: function () {
    claims.active = real.active;
    claims.claim = real.claim;
    Lock.acquire = real.acquire;
    Lock.release = real.release;
  } };
}

const REQ = { headers: { host: 'sts.test' }, protocol: 'https', query: {},
  get: function () {
    log.debug('Entering get().');
    log.debug('Leaving get().');
    return 'sts.test';
  } };

// A reader of documents over a stand-in for the wire. `named` is what a
// document calls its client; `over` replaces what the reader depends on.
function reader(over) {
  log.debug('Entering reader().');
  const { ClientIdMetadata } = require('../oauth-oidc/client_id_metadata');
  const out = { dials: 0, named: 'cinc', instance: null };
  out.instance = new ClientIdMetadata(Object.assign(
    ClientIdMetadata.defaultDeps(), { fedHttp: function () {
      return { fetchPublished: async function (url) {
        out.dials += 1;
        return { ok: true, status: HttpStatus.OK, headers: {},
          contentType: 'application/json', body: Buffer.from(JSON.stringify({
            client_id: url, client_name: out.named,
            token_endpoint_auth_method: 'none',
            redirect_uris: [ORIGIN + '/cb'],
            grant_types: ['authorization_code'] })) };
      }, vetHost: async function () {
        return { ok: true };
      } };
    } }, over || {}));
  log.debug('Leaving reader().');
  return out;
}

function url() {
  log.debug('Entering url().');
  log.debug('Leaving url().');
  return ORIGIN + '/' + hex();
}

// Who has a name, by any kind of it.
function holders(k, name) {
  log.debug('Entering holders().');
  const all = k.applications.everyForName(name)
    .concat(k.applications.everyForClientId(name)).map(function (one) {
      return one.identifier;
    });
  log.debug('Leaving holders(). ' + all.length);
  return Array.from(new Set(all));
}

function giveTo(identifier, name) {
  log.debug('Entering giveTo().');
  log.debug('Leaving giveTo().');
  return { identifier: identifier, kind: 'gnap-client', name: identifier,
           protocols: ['gnap'], fields: { gnapInstanceId: [name] } };
}

function byAdminApi(identifier, name) {
  log.debug('Entering byAdminApi().');
  log.debug('Leaving byAdminApi().');
  return doors().api('create', { identifier: identifier, name: identifier,
    protocols: ['gnap'], 'field.gnapInstanceId': name });
}

async function heldByAnother(double, name) {
  log.debug('Entering heldByAnother().');
  const held = await double.claim({ applicationNames: [name],
    realm: require('../common/realms').currentId(), waitMs: 0 });
  log.debug('Leaving heldByAnother(). ' + held.ok);
  return held;
}

// Is the name free? Asked without waiting.
async function free(double, name) {
  log.debug('Entering free().');
  await pause(20);
  const held = await heldByAnother(double, name);
  if (held.ok) {
    await held.settle(false);
  }
  log.debug('Leaving free(). ' + held.ok);
  return held.ok;
}

async function atOnce(t, k) {
  log.debug('Entering atOnce().');
  const { restore } = claimed();
  const r = reader();
  try {
    for (const first of ['document', 'administrator']) {
      const name = url();
      const other = 'cinc-app-' + hex();
      const start = { document: function () {
        return r.instance.ensure(REQ, name);
      }, administrator: function () {
        return byAdminApi(other, name);
      } };
      const second = first === 'document' ? 'administrator' : 'document';
      const one = start[first]();
      const two = start[second]();
      const got = {};
      got[first] = await one;
      got[second] = await two;
      const has = holders(k, name);
      const byDocument = got.document.ok === true;
      const byAdmin = got.administrator.status === HttpStatus.OK;
      t.check(byDocument !== byAdmin && has.length === 1 &&
        has[0] === (byDocument ? name : other), '1. at once, the ' + first +
        ' first: one of the two has the name and the other is refused',
      JSON.stringify([got, has]));
    }
  } finally {
    restore();
    log.debug('Leaving atOnce().');
  }
}

async function waits(t, k) {
  log.debug('Entering waits().');
  const { double, restore } = claimed();
  const r = reader();
  try {
    const acts = {
      'a registration from its document': function (name) {
        return r.instance.ensure(REQ, name);
      },
      'an administrator\'s': function (name) {
        return r.instance.preRegister(REQ, name, 'cinc-admin');
      }
    };
    for (const what of Object.keys(acts)) {
      const name = url();
      const winner = 'cinc-winner-' + hex();
      const held = kit.must(await heldByAnother(double, name), 'the claim');
      let answered = false;
      const pending = acts[what](name).then(function (got) {
        answered = true;
        return got;
      });
      await pause(HELD_MS);
      const waited = !answered;
      kit.must(k.applications.createApplication(giveTo(winner, name)),
               'the other writer\'s write');
      await held.settle(true);
      const got = await pending;
      const has = holders(k, name);
      t.check(waited && got.ok === false && has.length === 1 &&
        has[0] === winner && !k.applications.get(name), '2. ' + what +
        ' waits for the writer holding the name, and once that one has ' +
        'written it registers nothing', JSON.stringify([waited, got, has]));
    }
  } finally {
    restore();
    log.debug('Leaving waits().');
  }
}

async function refused(t, k) {
  log.debug('Entering refused().');
  const claims = require('../ldap/directory_create_claims');
  const { double, restore } = claimed();
  const wait = claims.DirectoryCreateClaims.CLAIM_WAIT_MS;
  claims.DirectoryCreateClaims.CLAIM_WAIT_MS = HELD_MS;
  const r = reader();
  const transient = function (got) {
    return got.ok === false && got.code === TRY_AGAIN &&
      got.transient === true &&
      got.status === HttpStatus.SERVICE_UNAVAILABLE &&
      got.error === 'temporarily_unavailable' &&
      !/STS-/.test(got.description);
  };
  try {
    const name = url();
    let held = kit.must(await heldByAnother(double, name), 'the claim');
    let got = await r.instance.ensure(REQ, name);
    t.check(transient(got) && holders(k, name).length === 0,
      '3. a name held past the wait is a 503 (' + TRY_AGAIN + ') and ' +
      'nothing is registered', JSON.stringify([got, holders(k, name)]));
    await held.settle(false);
    got = await r.instance.ensure(REQ, name);
    t.check(got.ok && k.applications.clientConfigOf(name).known,
      '3. and the next request registers it: nothing of the refusal was ' +
      'kept', JSON.stringify(got));

    r.named = 'cinc, renamed';
    kit.must(await r.instance.expire(name), 'the expiry');
    held = kit.must(await heldByAnother(double, name), 'the claim');
    got = await r.instance.ensure(REQ, name);
    const shown = r.instance.describe(name) || {};
    t.check(transient(got) && shown.refusedAt === '' &&
      k.applications.get(name).name === 'cinc', '3. a client that is ' +
      'registered is told the same: it is as it was, and its document is ' +
      'not marked refused', JSON.stringify([got, shown]));
    await held.settle(false);
    got = await r.instance.ensure(REQ, name);
    t.check(got.ok && k.applications.get(name).name === 'cinc, renamed',
      '3. and the next request writes the changed document',
      JSON.stringify([got, k.applications.get(name).name]));

    const unread = url();
    const claim = claims.claim;
    claims.claim = function () {
      return Promise.resolve({ ok: false, reason: 'store',
                               code: 'STS-LDAP-0093', what: unread });
    };
    try {
      got = await r.instance.ensure(REQ, unread);
    } finally {
      claims.claim = claim;
    }
    t.check(transient(got) && holders(k, unread).length === 0,
      '3. a store that cannot be asked is the same', JSON.stringify(got));

    const mine = url();
    held = kit.must(await heldByAnother(double, mine), 'the claim');
    got = await r.instance.preRegister(REQ, mine, 'cinc-admin');
    t.check(got.ok === false && require('../common/error_codes')
      .codeOf(got) === TRY_AGAIN && !/STS-/.test(JSON.stringify(got)) &&
      holders(k, mine).length === 0, '5. an administrator is told to try ' +
      'again', JSON.stringify(got));
    await held.settle(false);
    got = await r.instance.preRegister(REQ, mine, 'cinc-admin');
    t.check(got.ok && holders(k, mine)[0] === mine, '5. and then may',
            JSON.stringify(got));
  } finally {
    claims.DirectoryCreateClaims.CLAIM_WAIT_MS = wait;
    restore();
    log.debug('Leaving refused().');
  }
}

async function givenBack(t, k) {
  log.debug('Entering givenBack().');
  const { double, events, restore } = claimed();
  const real = require('../common/applications');
  const failing = function (register) {
    return reader({ applications: function () {
      return Object.assign({}, real, { register: register });
    } });
  };
  const refuses = failing(function () {
    return null;
  });
  const throws = failing(function () {
    throw new Error('the register failed on purpose');
  });
  const fine = reader();
  const ensure = function (r, name) {
    return r.instance.ensure(REQ, name);
  };
  const preRegister = function (r, name) {
    return r.instance.preRegister(REQ, name, 'cinc-admin')
      .catch(function (e) {
        log.debug('Caught in givenBack(): ' + ((e && e.message) || e));
        return { ok: false, threw: e.message };
      });
  };
  try {
    const cases = [
      ['4. refuses', refuses, ensure, false],
      ['4. throws', throws, ensure, false],
      ['4. succeeds', fine, ensure, true],
      ['5. refuses for an administrator', refuses, preRegister, false],
      ['5. throws for an administrator', throws, preRegister, false],
      ['5. succeeds for an administrator', fine, preRegister, true]
    ];
    for (const [what, r, act, ok] of cases) {
      const name = url();
      events.length = 0;
      const got = await act(r, name);
      const took = events.indexOf('name') >= 0;
      t.check(got.ok === ok && took && await free(double, name) &&
        holders(k, name).length === (ok ? 1 : 0), what.slice(0, 3) +
        'where register() ' + what.slice(3) + ', the claim was taken and ' +
        'is given back at once', JSON.stringify([got, events]));
    }
    const name = url();
    await ensure(fine, name);
    kit.must(await fine.instance.expire(name), 'the expiry');
    events.length = 0;
    const dials = fine.dials;
    const got = await ensure(fine, name);
    t.check(got.ok && fine.dials === dials + 1 &&
      events.indexOf('name') < 0, '4. a document that says what it said is ' +
      'fetched and claims no name', JSON.stringify([got, events]));
  } finally {
    restore();
    log.debug('Leaving givenBack().');
  }
}

async function order(t, k) {
  log.debug('Entering order().');
  const operator = kit.person(k, 'cinc-operator-' + hex());
  kit.must(require('../admin-ui/admin_rbac').grant(operator.name, 'write', {
    via: 'client_id_name_claim', actor: 'cinc',
    realm: require('../common/realms').currentId() }), 'Admin Write');
  const ready = await k.ldap.listen().whenReady;
  const s = doors().socketOf(k.ldap, ready.port);
  const { events, restore } = claimed();
  const r = reader();
  const under = ',' + k.ldap.applicationsDn();
  const entry = function (id, name) {
    return { objectclass: ['top', 'applicationProcess'], cn: [id],
             appIdentifier: [id], oauthClientId: [name] };
  };
  const plain = 'cinc-plain-' + hex();
  kit.must(k.applications.createApplication({ identifier: plain,
    kind: 'oauth2-client', name: plain }), 'an application');
  const taken = {
    'a registration from its document': function (name) {
      return r.instance.ensure(REQ, name);
    },
    'an administrator\'s, from its document': function (name) {
      return r.instance.preRegister(REQ, name, 'cinc-admin');
    },
    'POST /admin-api/applications/create': function (name) {
      const id = 'cinc-made-' + hex();
      return doors().api('create', { identifier: id, name: id,
        kind: 'oauth2-client', 'field.oauthClientId': name });
    },
    'an LDAP add': function (name) {
      const id = 'cinc-added-' + hex();
      return s.add(operator.dn, 'cn=' + id + under, entry(id, name));
    },
    'an LDAP modify': function (name) {
      return s.modify(operator.dn, 'cn=' + plain + under, 'add',
                      'oauthClientId', [name]);
    }
  };
  try {
    for (const door of Object.keys(taken)) {
      const name = url();
      events.length = 0;
      const got = await taken[door](name);
      await pause(50);
      t.check(events.join(', ') ===
        'document, name, name back, document back' &&
        holders(k, name).length === 1, '6. ' + door + ' claims the ' +
        'document and then the name, and gives the document back last',
      JSON.stringify([events, got, holders(k, name)]));
    }
    // A write that throws inside both claims is answered and gives them back.
    const name = url();
    const claims = require('../ldap/directory_create_claims');
    const claim = claims.claim;
    claims.claim = async function (spec) {
      const held = await claim(spec);
      if ((spec.applicationNames || []).indexOf(name) >= 0) {
        // The claim is held: the write made again inside it meets this.
        k.applications.noteDirectoryWrite = function () {
          throw new Error('the write failed on purpose');
        };
      }
      return held;
    };
    const note = k.applications.noteDirectoryWrite;
    events.length = 0;
    let got = null;
    try {
      const id = 'cinc-thrown-' + hex();
      got = await s.add(operator.dn, 'cn=' + id + under, entry(id, name));
    } finally {
      claims.claim = claim;
      k.applications.noteDirectoryWrite = note;
    }
    await pause(50);
    t.check(got.code === LDAP_OPERATIONS_ERROR && events.join(', ') ===
      'document, name, name back, document back', '6. an LDAP add that ' +
      'throws inside them is answered, and both are given back',
    JSON.stringify([got, events]));
  } finally {
    restore();
    k.ldap.close();
    log.debug('Leaving order().');
  }
}

// ---------------------------------------------------------------------------
// 7. TWO PROCESSES ON ONE STORE. The parent keeps the claims and what was
// committed. Each child holds a directory of its own and hears of the other's
// writes only when it asks, as two nodes do. A name is first decided when
// both have asked for it, so every one of them is contended, and each process
// is asked about first for half of them.
// ---------------------------------------------------------------------------
async function nodeChild(role) {
  log.debug('Entering nodeChild(). ' + role);
  const waiting = new Map();
  let nextId = 1;
  let begin = null;
  const began = new Promise(function (resolve) {
    begin = resolve;
  });
  process.on('message', function (message) {
    if (message.go) {
      begin(message.names);
      return;
    }
    waiting.get(message.id)(message.value);
    waiting.delete(message.id);
  });
  const ask = function (op, value) {
    return new Promise(function (resolve) {
      const id = nextId;
      nextId += 1;
      waiting.set(id, resolve);
      process.send({ ask: op, id: id, value: value });
    });
  };
  require('../common/protocol_stack');
  const k = kit.registers();
  const config = require('../common/config');
  kit.must(config.setOverride('oauth2.clientIdMetadataDocuments', 'true'),
           'documents on');
  kit.must(config.setOverride('oauth2.clientIdMetadataAllowed', ORIGIN),
           'the origin accepted');
  const sync = async function () {
    (await ask('read')).forEach(function (row) {
      if (row.role !== role && !k.applications.get(row.identifier)) {
        kit.must(k.applications.createApplication(
          row.role === 'document' ? { identifier: row.identifier,
            kind: 'oauth2-client', name: row.identifier }
          : giveTo(row.identifier, row.name)), 'the other\'s write');
      }
    });
  };
  claimed({
    claims: {
      claimMany: function (spec) {
        return ask('claim', spec.entries);
      },
      releaseMany: function (handles) {
        return ask('release', handles);
      },
      // The write commits, and its claim goes back with it.
      releaseAtCommit: async function (handles) {
        for (const handle of handles) {
          if (handle.value.indexOf(ORIGIN) !== 0) {
            continue;
          }
          for (const identifier of holders(k, handle.value)) {
            await ask('write', { name: handle.value, role: role,
                                 identifier: identifier });
          }
        }
        await ask('release', handles);
        return { released: true };
      }
    },
    loadPersistence: function () {
      return { clusterStore: function () {
        return {};
      }, syncNow: sync, flushWhenReleased: function () {
        return Promise.resolve({});
      } };
    }
  });
  const r = reader({ catchUp: sync });
  process.send({ ready: true });
  const names = await began;
  const outcomes = await Promise.all(names.map(async function (name) {
    if (role === 'document') {
      const got = await r.instance.ensure(REQ, name);
      return { name: name, ok: got.ok, code: got.code || '' };
    }
    const got = await byAdminApi('cinc-app-' + hex(), name);
    return { name: name, ok: got.status === HttpStatus.OK,
             code: got.code || '' };
  }));
  await pause(HELD_MS);
  await sync();
  process.send({ result: outcomes.map(function (one) {
    return Object.assign(one, { holders: holders(k, one.name) });
  }) });
  log.debug('Leaving nodeChild().');
}

// The parent's half: the store.
function twoProcesses() {
  log.debug('Entering twoProcesses().');
  const names = [];
  for (let i = 0; i < RACES; i += 1) {
    names.push(url());
  }
  const claims = new Map();
  const askedBy = new Map();
  const early = new Map();
  const written = [];
  let contended = 0;
  const decide = function (entries, role) {
    // Every name of the write, or none.
    const taken = entries.findIndex(function (entry) {
      return claims.has(entry.value);
    });
    if (taken >= 0) {
      contended += 1;
      return { ok: false, reason: 'used', index: taken };
    }
    return { ok: true, handles: entries.map(function (entry) {
      claims.set(entry.value, role);
      return { value: entry.value };
    }) };
  };
  const answer = function (message, role, reply) {
    if (message.ask === 'claim') {
      const value = message.value.map(function (entry) {
        return entry.value;
      }).filter(function (one) {
        return names.indexOf(one) >= 0;
      })[0];
      const asked = askedBy.get(value) || new Set();
      asked.add(role);
      askedBy.set(value, asked);
      const now = function () {
        reply(decide(message.value, role));
      };
      if (value && asked.size < 2) {
        early.set(value, now);
        return;
      }
      const other = early.get(value);
      early.delete(value);
      const mine = role === FIRST[names.indexOf(value) % 2];
      (other ? (mine ? [now, other] : [other, now]) : [now])
        .forEach(function (one) {
          one();
        });
    } else if (message.ask === 'release') {
      message.value.forEach(function (handle) {
        if (claims.get(handle.value) === role) {
          claims.delete(handle.value);
        }
      });
      reply(message.value.length);
    } else if (message.ask === 'write') {
      written.push(message.value);
      reply(true);
    } else {
      reply(written);
    }
  };
  log.debug('Leaving twoProcesses().');
  return new Promise(function (resolve) {
    const children = {};
    const results = {};
    let ready = 0;
    const finish = function (error) {
      clearTimeout(timer);
      Object.keys(children).forEach(function (role) {
        children[role].removeAllListeners('exit');
        children[role].kill();
      });
      resolve({ error: error, names: names, results: results,
                written: written, contended: contended,
                left: claims.size });
    };
    const timer = setTimeout(function () {
      finish('the two processes did not finish');
    }, TWO_PROCESSES_MS);
    ['document', 'administrator'].forEach(function (role) {
      const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal',
        STS_LOG_LEVEL: 'fatal', LDAP_PORT: '0', LDAPS_PORT: '0' });
      env[ROLE_VAR] = role;
      const child = childProcess.fork(__filename, [], { env: env,
                                                        silent: true });
      children[role] = child;
      let said = '';
      child.stderr.on('data', function (chunk) {
        said = (said + chunk).slice(-1500);
      });
      child.stdout.resume();
      child.on('exit', function (code) {
        finish('the ' + role + ' process ended (' + code + '): ' + said);
      });
      child.on('message', function (message) {
        if (message.ready) {
          ready += 1;
          if (ready === 2) {
            Object.keys(children).forEach(function (one) {
              children[one].send({ go: true, names: names });
            });
          }
        } else if (message.result) {
          results[role] = message.result;
          if (Object.keys(results).length === 2) {
            finish('');
          }
        } else {
          answer(message, role, function (value) {
            setImmediate(function () {
              if (child.connected) {
                child.send({ id: message.id, value: value });
              }
            });
          });
        }
      });
    });
  });
}

async function inTwo(t) {
  log.debug('Entering inTwo().');
  const got = await twoProcesses();
  t.check(!got.error && got.contended >= RACES, '7. two processes ask for ' +
    'each of ' + RACES + ' names at once', got.error || got.contended);
  t.check(!got.error && FIRST.every(function (role) {
    return got.results[role].filter(function (one) {
      return one.ok;
    }).length === RACES / 2;
  }), '7. each process, first for half of them, has that half',
  JSON.stringify(got.results).slice(0, 1400));
  const wrong = got.error ? got.names : got.names.filter(function (name) {
    const by = ['document', 'administrator'].map(function (role) {
      return got.results[role].filter(function (one) {
        return one.name === name;
      })[0];
    });
    const written = got.written.filter(function (row) {
      return row.name === name;
    });
    const loser = by.filter(function (one) {
      return !one.ok;
    })[0] || {};
    return by.filter(function (one) {
      return one.ok;
    }).length !== 1 || written.length !== 1 ||
      [CLASH, 'STS-OAUTH-1112'].indexOf(loser.code) < 0 ||
      !by.every(function (one) {
        return JSON.stringify(one.holders) ===
          JSON.stringify([written[0].identifier]);
      });
  });
  t.check(wrong.length === 0, '7. each is registered by one of them, ' +
    'refused to the other, and both then find that one application by it',
  JSON.stringify([wrong, got.results, got.written]).slice(0, 1400));
  t.check(got.left === 0, '7. and no claim is left', got.left);
  log.debug('Leaving inTwo().');
}

async function inside(t) {
  log.debug('Entering inside().');
  require('../common/protocol_stack');
  const k = kit.registers();
  await kit.inRealm(k, 'cinc', async function () {
    const realms = require('../common/realms');
    const here = realms.currentId();
    kit.must(realms.setOverride(here, 'oauth2.clientIdMetadataDocuments',
                                true), 'documents on');
    kit.must(realms.setOverride(here, 'oauth2.clientIdMetadataAllowed',
                                ORIGIN), 'the origin accepted');
    for (const part of [atOnce, waits, refused, givenBack, order]) {
      try {
        await part(t, k);
      } catch (e) {
        log.debug('Caught in inside(): ' + ((e && e.message) || e));
        t.check(false, part.name + ' ran to its end', e && e.stack);
      }
    }
  });
  await inTwo(t);
  log.debug('Leaving inside().');
}

function run(t) {
  log.debug('Entering run().');
  ownProcess(t, __filename, 28);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'client_id_name_claim',
  describe: 'A client registered from its metadata document claims its name ' +
    'across the processes that write one store (#3618)',
  run: run,
  inside: inside
};

if (require.main === module && process.env[ROLE_VAR]) {
  nodeChild(process.env[ROLE_VAR]).catch(function (e) {
    log.debug('Caught in the child: ' + ((e && e.message) || e));
    process.stderr.write(String((e && e.stack) || e), function () {
      process.exit(1);
    });
  });
}
