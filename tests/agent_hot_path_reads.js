// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hot_path_reads.js
//
// ===========================================================================
// NO REQUEST OF AN AGENT'S READS A WHOLE REGISTER (#3028, section 21).
//
// A child process runs the whole protocol stack. Every door below is measured
// (`tools/whole_reads.js`) with FEW agents in the realm and again with MANY,
// each with its delegation, session, host, hold and risk fact.
//
// 1. Each door does what it is for, both times, reads no register whole,
//    makes no walk that came with the size, and makes as many reads with MANY
//    agents as with FEW.
// 2. The same straight after a write: a group deleted, an agent added. A
//    write that did not say where it landed makes the next request read the
//    registers again.
// 3. A register at its cap makes room for one more row without reading the
//    rows it holds, and what goes is the oldest.
// 4. What a realm with no agent, or with one, answers is not a listing.
//
// A door is added to `doors` in the child. A register at its cap is added to
// `full`.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'agent_hot_path_reads',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.AHP_ROOT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const FEW = 10;
  const MANY = 1000;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const done = function () {
    require('fs').writeFileSync(process.env.AHP_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const kit = require(ROOT_DIR + '/tests/tools/agent_authz_world.js');
    const whole = require(ROOT_DIR + '/tests/tools/whole_reads.js');
    const chain = require(ROOT_DIR +
      '/tests/protocol/token_exchange_chain_kit.js');
    const k = kit.registers();
    require(ROOT_DIR + '/common/config')
      .setOverride('ldap.maxEntries', '100000');
    // Every host names an application of its own (#3521), and the register
    // of hosts is filled to its cap below. A thousand entries under
    // ou=applications would be a fixture of their own, past
    // applications.max, so the names of the hosts that fill it (FILL) are
    // applications of a register beside the realm's. Every other name, the
    // measured agents' clients among them, is read from the realm's own.
    const FILL = 'filler-';
    const registered = require(ROOT_DIR + '/common/applications');
    const filler = function (name) {
      return { identifier: name, fields: { oauthClientId: [name] } };
    };
    k.hosts.deps.applications = function () {
      return {
        get: function (name) {
          return String(name).indexOf(FILL) === 0 ? filler(name)
            : registered.get(name);
        },
        everyForClientId: function (clientId) {
          return String(clientId).indexOf(FILL) === 0 ? [filler(clientId)]
            : registered.everyForClientId(clientId);
        }
      };
    };
    // An operation with no class needs an approval.
    require(ROOT_DIR + '/common/config')
      .setOverride('agents.operationClasses', 'read=read,openid=read');
    const server = http.createServer(require(ROOT_DIR + '/common/app'));
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const base = 'http://127.0.0.1:' + server.address().port;
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const TYPE = 'urn:ietf:params:oauth:token-type:';

    note(require(ROOT_DIR + '/common/agents').anyAgent() === false,
      '4. a realm with no agent has none');
    const w = kit.ready(k);
    note(require(ROOT_DIR + '/common/agents').anyAgent() === true,
      '4. and with one it has');
    const web = 'web-' + nodeCrypto.randomBytes(4).toString('hex');
    const back = 'https://client.example/' + web;
    kit.must(k.applications.createApplication({ identifier: web,
      protocols: ['oauth2'], fields: { oauthClientId: [web],
        oauthClientSecret: 'secret-' + web, oauthRedirectUri: [back],
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: ['openid'],
        oauthGrantType: ['authorization_code'] } }), 'the web client');
    kit.must(k.applications.createApplication({ identifier: 'api-' + web,
      protocols: ['oauth2'], fields: { oauthClientId: ['api-' + web],
        oauthAudience: [kit.RESOURCE] } }), 'the API');
    const act = 'agent-' + nodeCrypto.randomBytes(4).toString('hex');
    kit.must(k.applications.createApplication({ identifier: act,
      protocols: ['oauth2'], fields: { oauthClientId: [act],
        oauthClientSecret: 'secret-' + act,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: ['openid'],
        oauthGrantType: [EXCHANGE, 'refresh_token',
          'client_credentials'] } }), 'the agent\'s second client');
    kit.must(k.agents.act('issueCredential', { id: w.agent.id,
      kind: 'oauth-client', ref: act }, 'the-admin'), 'its credential');
    const own = kit.must(k.hosts.create({ administrator: true,
      name: 'the-admin' }, { displayName: 'second host',
      owners: [w.owner.dn], clientId: act }), 'its host').host.id;

    const post = async function (where, form) {
      // A connection of its own: a kept one dies while a fill holds the
      // process.
      const r = await fetch(base + where, { method: 'POST',
        headers: { Connection: 'close' },
        body: new URLSearchParams(form) });
      const text = await r.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { error: text.slice(0, 200) + e.message };
      }
      return json;
    };
    const as = function (client, form) {
      return post('/oauth2/token', Object.assign({ client_id: client,
        client_secret: 'secret-' + client }, form));
    };
    const granted = await chain.authorizationCode(base, { clientId: web,
      redirectUri: back, username: w.owner.name, password: 'x',
      scope: 'openid', extra: { resource: kit.RESOURCE } });
    const person = await as(web, { grant_type: 'authorization_code',
      code: granted.code, code_verifier: granted.verifier,
      redirect_uri: back });
    const exchange = function (asked) {
      return as(act, { grant_type: EXCHANGE,
        subject_token: person.access_token,
        subject_token_type: TYPE + 'access_token',
        requested_token_type: TYPE + asked,
        resource: kit.RESOURCE, scope: 'openid' });
    };
    const held = {};
    const why = function (json, member) {
      return json[member] ? '' : JSON.stringify(json).slice(0, 300);
    };
    const hostSessions = require(ROOT_DIR + '/common/agent_host_sessions');
    const projections = kit.doorsOf(w);
    // Each answers '' when it did what it is for.
    const doors = {
      'a token exchange at the token endpoint': async function () {
        const got = await exchange('access_token');
        held.token = got.access_token;
        return why(got, 'access_token');
      },
      'introspection of its token': async function () {
        return why(await post('/oauth2/introspect',
          { token: held.token }), 'active');
      },
      'a refresh at the token endpoint': async function () {
        const got = await as(act, { grant_type: 'refresh_token',
          refresh_token: held.refresh });
        held.refresh = got.refresh_token || held.refresh;
        return why(got, 'access_token');
      },
      'a credential\'s use for a token of its own': async function () {
        return why(await as(act, { grant_type: 'client_credentials',
          scope: 'openid', resource: kit.RESOURCE }), 'access_token');
      },
      'a GNAP derivation': projections.GNAP,
      'a WS-Trust request': projections['WS-Trust'],
      'the token\'s use': projections.use,
      'an evaluation': async function () {
        const got = kit.ask(k, w.agent.urn);
        return got && got.permit ? '' : JSON.stringify(got);
      },
      'an evaluation about nobody': async function () {
        const got = kit.ask(k, 'urn:uuid:' + nodeCrypto.randomUUID());
        return !got || got.permit === false ? '' : JSON.stringify(got);
      },
      'a host session\'s use': async function () {
        return hostSessions.acting(act, true, 'client_secret_post')
          ? '' : 'no session';
      },
      'an execution session opened and ended': async function () {
        const id = kit.session(k, w.agent.urn, w.relationship);
        return k.sessions.terminate(id).ok === false ? 'not ended' : '';
      }
    };
    held.refresh = (await exchange('refresh_token')).refresh_token;
    note(!!held.refresh, 'fixture: a refresh token');

    let made = 1;
    const another = async function () {
      made += 1;
      const it = kit.agent(k, w.owner, { client: false });
      kit.must(k.agents.act('issueCredential', { id: it.id,
        kind: 'workload', issuer: 'https://issuer.example',
        subject: 'workload ' + made }, 'the-admin'), 'a workload');
      const row = kit.grant(k, w.owner.dn, it.urn);
      kit.session(k, it.urn, row.id);
      // The register holds HOST_CAP hosts, and two are there.
      if (made < MANY - 2) {
        // A host names an application (#3521), each one here its own.
        const runs = FILL + made + '-' + web;
        const at = kit.must(k.hosts.create({ administrator: true,
          name: 'the-admin' }, { displayName: 'host ' + made,
          owners: [w.owner.dn], application: runs }), 'a host').host.id;
        kit.must(await k.holds.place({ hostId: at, hosts: [{ id: at }],
          userId: w.owner.name }, 'the-admin'), 'a hold');
      }
      k.facts.record({ subject: it.urn, score: 1, realm: '' });
      return it;
    };
    const fill = async function (to) {
      while (made < to) {
        await another();
      }
    };
    // A session that opened is scored after its request. What `stir()` opened
    // is no read of the door that is measured next.
    const scoring = new Set();
    const events = require(ROOT_DIR + '/risk/agent_events').deps;
    const independent = events.independent;
    events.independent = function (run) {
      const out = Promise.resolve(independent(run));
      scoring.add(out);
      return out;
    };
    const quiet = async function () {
      await Promise.allSettled(Array.from(scoring));
      scoring.clear();
    };
    // The writes a realm sees all day, none of them this agent's.
    let stirred = 0;
    const stir = async function () {
      stirred += 1;
      const name = 'group-' + stirred + '-' + web;
      kit.must(k.ldap.createGroup(name, { members: [w.owner.name] }),
        'a group');
      if (!k.ldap.deleteGroupEntry(k.ldap.groupDnFor(name))) {
        throw new Error('fixture: the group was not deleted');
      }
      await another();
    };

    const round = async function (stirring) {
      const out = {};
      for (const name of Object.keys(doors)) {
        // Once unmeasured: the first use after a fill brings an index up to
        // the writes that filled it.
        await doors[name]();
        if (stirring) {
          await stir();
        }
        await quiet();
        out[name] = await whole.measure(doors[name]);
      }
      return out;
    };
    const told = function (counts) {
      return JSON.stringify(Object.keys(counts).sort().map(function (one) {
        return one + '=' + counts[one];
      }));
    };
    await fill(FEW);
    const small = { still: await round(false), stirred: await round(true) };
    await fill(MANY);
    note(k.agents.presentCount() >= MANY, 'fixture: ' + MANY + ' agents',
      k.agents.presentCount());
    const large = { still: await round(false), stirred: await round(true) };
    [['still', '1. '], ['stirred', '2. after a write, ']]
      .forEach(function (one) {
        Object.keys(doors).forEach(function (name) {
          const few = small[one[0]][name];
          const many = large[one[0]][name];
          note(few.answer === '' && many.answer === '',
            one[1] + name + ': it does what it is for',
            few.answer + ' | ' + many.answer);
          note(told(few.whole) === '[]' && told(many.whole) === '[]',
            one[1] + name + ': no register is read whole',
            told(few.whole) + ' | ' + told(many.whole));
          note(whole.added(few, many).length === 0,
            one[1] + name + ': no walk came with the ' + MANY + ' agents',
            whole.added(few, many).join(' | '));
          note(told(few.reads) === told(many.reads),
            one[1] + name + ': as many reads with ' + MANY + ' agents as ' +
            'with ' + FEW, whole.more(few, many).join(' | ') + ' and ' +
              whole.more(many, few).join(' | '));
        });
      });
    note(large.still['a token exchange at the token endpoint']
      .reads['store.get'] > 0, 'the reads are counted');
    const probe = await whole.measure(function () {
      return k.agents.list({}).total;
    });
    note(probe.whole && told(probe.whole) !== '[]' &&
      whole.added({ walked: {} }, probe).length > 0,
    'and a listing of the register is seen as one', told(probe.whole));
    note(!!own, 'fixture: the second host');

    // --- 3. A register at its cap.
    const HOUR = 60 * 60 * 1000;
    const now = Date.parse('2030-01-01T00:00:00Z');
    const clock = function () {
      return now;
    };
    const Correlation = require(ROOT_DIR +
      '/common/agent_correlation').constructor;
    const Notices = require(ROOT_DIR + '/common/agent_notices').constructor;
    const Links = require(ROOT_DIR +
      '/common/agent_evidence_mail').constructor;
    const Sessions = k.sessions.constructor;
    const Explanations = require(ROOT_DIR + '/xacml/agent_explanations')
      .AgentExplanations;
    const AgentStore = require(ROOT_DIR + '/common/agent_store');
    // Row 0 is the oldest, and there is a row every second.
    const at = function (i, cap) {
      return now - (cap - i + 1) * 1000;
    };
    const full = {
      'correlation': function () {
        const store = Correlation.localStore();
        const cap = 5000;
        for (let i = 0; i < cap; i += 1) {
          store.put('r' + i, { id: 'r' + i, at: at(i, cap), facts: {} });
        }
        const one = new Correlation({ store: store, now: clock, max: cap });
        return { store: store, first: 'r0', last: 'r' + (cap - 1), cap: cap,
                 write: function () {
                   return one.append('new', 'issuance', 'jti-1');
                 } };
      },
      'notices': function () {
        const store = Notices.localStore();
        const cap = Notices.REALM_CAP;
        for (let i = 0; i < cap; i += 1) {
          store.put('r' + i, { id: 'r' + i, person: 'p' + i, kind: '',
            ref: '', values: {}, at: at(i, cap) });
        }
        const one = new Notices({ store: store, now: clock,
          person: function (name) {
            return 'uid=' + name + ',ou=users,dc=example';
          } });
        return { store: store, first: 'r0', last: 'r' + (cap - 1), cap: cap,
                 write: function () {
                   return one.record({ person: 'new', kind: 'hold-placed',
                                       ref: 'x' }).ok;
                 } };
      },
      'evidence links': function () {
        const store = Links.localStore();
        const cap = 5000;
        for (let i = 0; i < cap; i += 1) {
          store.put('r' + i, { offerId: 'r' + i, tokenHash: 'h' + i,
            expiresAt: at(i, cap) });
        }
        const one = new Links({ links: store, now: clock, cap: cap });
        return { store: store, first: 'r0', last: 'r' + (cap - 1), cap: cap,
                 write: function () {
                   return one.roomForAnother();
                 } };
      },
      'explanations': function () {
        const store = AgentStore.local(Explanations.ROWS);
        const cap = 3000;
        for (let i = 0; i < cap; i += 1) {
          store.put('r' + i, { id: 'r' + i, at: at(i, cap), agentId: 'a',
                               delegator: '', sessionId: '' });
        }
        const one = new Explanations({ store: store, now: clock,
          cap: function () {
            return cap;
          } });
        return { store: store, first: 'r0', last: 'r' + (cap - 1), cap: cap,
                 write: function () {
                   one.record('new', {}, { policy: {} }, 'deny', '');
                   return !!store.get('new');
                 } };
      },
      'ended sessions': function () {
        const store = Sessions.localStore();
        const cap = Sessions.ENDED_CAP;
        for (let i = 0; i <= cap; i += 1) {
          store.put('r' + i, { id: 'r' + i, agentId: 'a', delegationId: 'd',
            audience: 'x', openedAt: now - HOUR * 24, expiresAt: now + HOUR,
            mark: '', endedAt: at(i, cap + 1), endReason: 'terminated' });
        }
        const one = new Sessions({ store: store, now: clock });
        return { store: store, first: 'r0', last: 'r' + cap, cap: cap,
                 write: function () {
                   return one.prune() > 0;
                 } };
      }
    };
    for (const name of Object.keys(full)) {
      const it = full[name]();
      const got = await whole.measure(async function () {
        return it.write();
      });
      note(got.answer === true && !it.store.get(it.first) &&
        !!it.store.get(it.last) && it.store.size() <= it.cap &&
        it.store.size() >= it.cap * 0.9 - 1,
      '3. ' + name + ' at the cap: the oldest go, and few of them',
      got.answer + ' ' + it.store.size());
      note(told(got.whole) === '[]' &&
        whole.added({ walked: {} }, got).length === 0 &&
        // An index key is asked for each hour of the retention.
        Object.keys(got.reads).every(function (one) {
          return got.reads[one] <= (one === 'store.first' ? 30 : 10) *
            AgentStore.BATCH;
        }), '3. ' + name + ' at the cap: the rows it holds are not read',
      told(got.whole) + told(got.walked) + told(got.reads));
    }
    server.close();
    done();
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    done();
  });
}

async function run(t) {
  log.debug('Entering run().');
  const out = path.join(os.tmpdir(), 'ahp-' + process.pid + '-' +
    Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal',
        STS_LOG_LEVEL: 'fatal', AHP_ROOT: ROOT, AHP_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 100,
    'the child process reported every finding',
    'exit ' + result.status + ' ' + (findings || []).length + ' ' +
      String(result.stderr || '').slice(-800)) || findings) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_hot_path_reads',
  describe: 'No request of an agent\'s reads a whole register, and none ' +
    'reads more with 1,000 agents than with 10 (#3028)',
  run: run
};
