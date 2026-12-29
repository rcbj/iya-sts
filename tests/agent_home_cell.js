// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_home_cell.js
//
// ===========================================================================
// THE PEOPLE OF AN AGENT WHO ARE HOMED IN ANOTHER CELL (#3259,
// `common/cell_people.ts`).
//
// The real directory and registers, in a process of their own, are the cell
// that asks. The home cell is the same module over people this directory
// does not hold, and the channel between them is JSON.
//
// 1. Without a question, somebody homed elsewhere reads as nobody, as in a
//    service of one cell, and nothing is asked.
// 2. The question: the person, whether the account is enabled, and the
//    groups that count; no attribute and no other group.
// 3. A person homed elsewhere can own, sponsor, operate, stand in for and
//    delegate, and own a host.
// 4. A page of many agents is one question.
// 5. Somebody disabled, or put out of a group, at home is so at the next
//    check, and not in the middle of one.
// 6. No answer refuses as unavailable, and is never "no such person": a home
//    that cannot be reached, an index that cannot be read, a transfer rule.
//    What only stops an agent works.
// 7. `guard()`: an operation that missed somebody runs again; a refusal
//    or a no after no answer is a 503 in the shape of its door.
// 8. The middleware asks for the people behind the agent a request is from,
//    and passes everything on in a service of one cell.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function main() {
  const root = process.env.AGK_ROOT;
  require(root + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const HttpStatus = w.load('common/http_status');
    const note = w.note;
    const people = w.load('common/cell_people');
    const ldap = w.load('ldap/ldap_server');
    const codes = w.load('common/error_codes');
    const accounts = w.load('common/account_state');
    const authority = w.load('common/delegator_authority');
    const question = w.load('common/agent_question');
    const routing = w.load('common/cell_routing');
    const roles = w.load('common/roles');
    const party = w.load('common/agent_delegations').AgentDelegations.party;
    const CellPeople = people.CellPeople;
    const HOME = 'cellb';
    const usersDn = w.alice.slice(w.alice.indexOf(',') + 1);

    // --- The home cell.
    const homed = new Map();
    const settler = function (name, more) {
      const uid = name + '-' + w.stamp;
      const made = Object.assign({ uid: uid, dn: 'uid=' + uid + ',' + usersDn,
        uuid: w.load('common/crypto').randomUuid(), groups: [],
        disabled: false }, more || {});
      homed.set(uid, made);
      return made;
    };
    const rules = { allowed: true, why: 'a>b is not listed' };
    const home = new CellPeople(Object.assign(CellPeople.defaultDeps(), {
      resident: function (asked) {
        const one = [...homed.values()].filter(function (each) {
          return asked.kind === 'uuid' ? each.uuid === asked.value
            : each.uid === asked.value;
        })[0];
        return one ? { dn: one.dn, origin: 'test', attributes: Object.assign({
          uid: [one.uid], entryuuid: [one.uuid], mail: ['x@example.test'],
          userpassword: ['{x}y'] }, one.disabled
          ? { pwdaccountlockedtime: ['000001010000Z'] } : {}) } : null;
      },
      groupsOf: function (dn) {
        return [...homed.values()].filter(function (each) {
          return each.dn === dn;
        })[0].groups;
      },
      release: function () {
        return rules;
      }
    }));

    // --- The asking cell.
    const calls = [];
    const net = { up: true, index: true, multi: true };
    Object.assign(people.deps, {
      isMulti: () => net.multi,
      here: () => 'cella',
      homesOf: async function (realm, asked) {
        if (!net.index) {
          throw new Error('the index is down');
        }
        return asked.map(function (one) {
          return [...homed.values()].some(function (each) {
            return each.uid === one.value || each.uuid === one.value;
          }) ? HOME : '';
        });
      },
      call: async function (cell, op, body) {
        calls.push({ cell: cell, op: op, count: body.people.length });
        if (!net.up) {
          throw new Error('nobody answers');
        }
        return JSON.parse(JSON.stringify(home.answer(
          JSON.parse(JSON.stringify(body)), 'cella')));
      }
    });
    const ask = function (about, fn) {
      return people.run(async function () {
        await people.prepare(about);
        return fn();
      });
    };
    const threw = function (fn) {
      try {
        fn();
      } catch (e) {
        return String(e.code || e.message);
      }
      return '';
    };

    // --- 1.
    const olga = settler('olga');
    note(w.agents.person(olga.dn).kind === 'none' &&
      w.agents.person(olga.uid).kind === 'none' && calls.length === 0,
    '1. nobody asked: they are nobody here, and no cell is asked');

    // --- 2.
    const group = function (name) {
      return w.must(ldap.createGroup(name + '-' + w.stamp, {}),
        'the group ' + name).dn;
    };
    const counted = group('agents-crew');
    const plain = group('book-club');
    const cn = (dn) => ldap.readGroupEntry(dn).cn ||
      dn.replace(/^cn=([^,]+),.*/, '$1');
    w.must(w.agents.act('create', { owner: counted, sponsor: w.alice,
      purpose: 'a crew\'s' }, 'agk'), 'an agent a group owns');
    olga.groups = [counted, plain].map(function (dn) {
      return { dn: dn, cn: cn(dn) };
    });
    const said = home.answer({ realm: 'default', people: [
      { kind: 'name', value: olga.uid }, { kind: 'uuid', value: olga.uuid },
      { kind: 'name', value: 'nobody-' + w.stamp }] }, 'cella').people;
    note(said.length === 3 && said[2] === null &&
      JSON.stringify(said[0]) === JSON.stringify(said[1]) &&
      Object.keys(said[0]).sort().join() === 'dn,enabled,groups,name,uuids' &&
      said[0].groups.join() === counted && said[0].enabled === true &&
      JSON.stringify(said).indexOf('example.test') < 0,
    '2. the answer is who, whether enabled, and the group that counts',
    JSON.stringify(said));
    note([{}, { people: [] }, { people: [{ kind: 'dn', value: 'x' }] },
      { people: new Array(251).fill({ kind: 'name', value: 'x' }) },
      { realm: 'no-such-realm', people: [{ kind: 'name', value: 'x' }] }]
      .every(function (body) {
        return !!threw(function () {
          home.answer(body, 'cella');
        });
      }), '2. what is no question is refused');

    // --- 3.
    const all = { people: [olga.dn] };
    const made = await ask(all, function () {
      const got = w.agents.act('create', { owner: olga.uid,
        sponsor: olga.dn, purpose: 'owned from elsewhere' }, 'agk');
      return got;
    });
    w.must(made, '3. an agent whose owner is homed elsewhere');
    const id = made.agent.id;
    const agent = { id: id, urn: 'urn:uuid:' + id };
    note(made.agent.owner === olga.dn && made.agent.sponsor === olga.dn,
      '3. it names them', JSON.stringify(made.agent).slice(0, 400));
    await ask(all, function () {
      w.must(w.agents.act('activate', { id: id }, 'agk'), '3. it is active');
      w.must(w.agents.act('update', { id: id, operators: [olga.uid] },
        'agk'), '3. they operate it');
      note(accounts.disabledState(olga.uid) === 'enabled' &&
        roles.rolesOf({ kind: 'user', name: olga.uid,
          authenticated: true }).length > 0,
      '3. their account and roles are read');
    });
    const row = await ask(all, function () {
      return w.delegate(olga.dn, agent);
    });
    const host = await ask(all, function () {
      // A host names an application (#3521).
      const runs = 'agk-elsewhere-' + w.stamp;
      w.must(w.load('common/applications').createApplication({
        identifier: runs, protocols: ['oauth2'],
        fields: { oauthClientId: [runs] } }), '3. an application');
      return w.must(w.hosts.create({ administrator: true, name: 'agk',
        realm: 'example' }, { displayName: 'elsewhere', owners: [olga.dn],
        application: runs }),
      '3. a host they own').host;
    });
    note(!!host && host.owners.join() === olga.dn, '3. and it names them');
    const gather = function () {
      return question.gather({ agentId: agent.urn, relationshipId: row,
                               door: 'oauth', only: 'chain' });
    };
    const inUse = await ask({ agents: [agent.urn] }, gather);
    note(inUse.ok === true && inUse.facts.standing.join() === 'stands' &&
      inUse.facts.sponsors.every((one) => one === 'enabled'),
    '3. a use finds the delegator and the sponsor standing',
    JSON.stringify(inUse).slice(0, 700));

    // --- 4.
    const crowd = [];
    for (let i = 0; i < 12; i++) {
      crowd.push(settler('crowd' + i));
    }
    await ask({ people: crowd.map((one) => one.dn) }, function () {
      crowd.forEach(function (one) {
        w.must(w.agents.act('create', { owner: one.dn, sponsor: w.alice,
          purpose: 'one of a page' }, 'agk'), 'an agent of a crowd');
      });
    });
    calls.length = 0;
    const page = await people.run(function () {
      return people.again(() => w.agents.views());
    });
    const owners = page.map((one) => one.owner);
    note(calls.length === 1 && crowd.every((one) =>
      owners.indexOf(one.dn) >= 0),
    '4. a page of many agents asks their home once',
    JSON.stringify({ calls: calls, owners: owners }).slice(0, 600));

    // --- 5.
    await ask({ agents: [agent.urn] }, function () {
      olga.disabled = true;
      note(gather().facts.standing.join() === 'stands',
        '5. one check sees one answer');
    });
    const after = await ask({ agents: [agent.urn] }, gather);
    note(after.ok === true && after.facts.standing.join() === 'gone' &&
      after.facts.sponsors.indexOf('disabled') >= 0,
    '5. disabled at home, they do not stand at the next check',
    JSON.stringify(after).slice(0, 600));
    await ask(all, function () {
      note(accounts.disabledState(olga.uid) === 'disabled',
        '5. and the account reads as disabled');
    });
    olga.disabled = false;
    const ownership = w.load('common/ownership');
    const inGroup = () => ownership.identityOf(olga.uid).keys
      .indexOf(ownership.dnKey(counted)) >= 0;
    const was = await ask(all, inGroup);
    olga.groups = [];
    const is = await ask(all, inGroup);
    note(was === true && is === false,
      '5. put out of a group at home, they are out of it here', was + ' ' +
      is);

    // --- 6.
    const troubles = [
      ['a home that does not answer', 'STS-CELL-0219', function (on) {
        net.up = !on;
      }],
      ['an index that cannot be read', 'STS-CELL-0219', function (on) {
        net.index = !on;
      }],
      ['a transfer rule', 'STS-CELL-0220', function (on) {
        rules.allowed = !on;
      }]];
    for (const [what, code, set] of troubles) {
      set(true);
      await ask(all, function () {
        note(threw(() => w.agents.person(olga.dn)) === code &&
          people.unanswered() === code, '6. ' + what + ' makes the read throw',
        people.unanswered());
      });
      const used = await ask({ agents: [agent.urn] }, gather);
      note(used.ok === false && used.reason === 'home' && used.code === code,
        '6. ' + what + ': a use says so, and not that nobody stands',
        JSON.stringify(used).slice(0, 400));
      const refused = await ask(all, function () {
        let got = null;
        try {
          got = w.agents.act('create', { owner: olga.dn, sponsor: w.alice,
            purpose: 'none' }, 'agk');
        } catch (e) {
          got = { ok: false, errors: [e.message] };
        }
        return { got: got, unanswered: people.unanswered() };
      });
      note(refused.got.ok === false && refused.unanswered === code,
        '6. ' + what + ': nothing is registered', JSON.stringify(refused));
      const stopped = await ask({ agents: [id], whole: true }, function () {
        const out = w.agents.act('suspend', { id: id, reason: 'x' }, 'agk');
        return { out: out, unanswered: people.unanswered() };
      });
      note(stopped.out.ok === true && stopped.unanswered === '',
        '6. ' + what + ': the agent can be suspended',
        JSON.stringify(stopped).slice(0, 400));
      set(false);
      await ask({ agents: [id], whole: true }, function () {
        w.revive(agent, row);
      });
    }
    await ask(all, function () {
      note(w.agents.one(id).owner === olga.dn &&
        w.agents.one(id).sponsor === olga.dn,
      '6. and who it names was kept');
    });

    // --- 7.
    const response = function () {
      const sent = { status: HttpStatus.OK, body: '', type: 'application/json',
                     headers: {} };
      const res = {
        sent: sent,
        headersSent: false,
        status: function (code) {
          sent.status = code;
          res.statusCode = code;
          return res;
        },
        statusCode: HttpStatus.OK,
        set: function (name, value) {
          sent.headers[name] = value;
          return res;
        },
        get: () => sent.type,
        type: function (type) {
          sent.type = type;
          return res;
        },
        json: (body) => res.send(JSON.stringify(body))
      };
      res.done = new Promise(function (resolve) {
        res.send = function (body) {
          sent.body = body;
          res.headersSent = true;
          resolve(sent);
          return res;
        };
      });
      return res;
    };
    const operation = async function (method, path, fn) {
      const res = response();
      let runs = 0;
      people.run(function () {
        return people.about({ method: method, path: path }, res, {},
          function () {
            runs += 1;
            fn(res);
          });
      });
      const sent = await res.done;
      return { runs: runs, status: sent.status, body: String(sent.body),
               code: codes.codeOf(res) };
    };
    const show = function (res) {
      res.status(HttpStatus.OK).send(JSON.stringify({
        kind: w.agents.person(olga.dn).kind }));
    };
    const refuse = function (res) {
      const found = w.agents.person(olga.dn).kind;
      if (found !== 'person') {
        codes.mark(res, 'STS-AGENT-0063');
      }
      res.status(found === 'person' ? HttpStatus.OK
        : HttpStatus.BAD_REQUEST).send(JSON.stringify({
        kind: found }));
    };
    const drawn = await operation('GET', '/admin-api/agents', show);
    note(drawn.runs === 2 && /person/.test(drawn.body),
      '7. a read that missed somebody runs again', JSON.stringify(drawn));
    const wrote = await operation('POST', '/admin-api/agents/create', refuse);
    note(wrote.runs === 2 && wrote.status === HttpStatus.OK && !wrote.code,
      '7. and so does a refusal, whose code is not kept',
      JSON.stringify(wrote));
    const once = await operation('POST', '/admin-api/agents/create', show);
    note(once.runs === 1, '7. and not what was done', JSON.stringify(once));
    net.up = false;
    const closed = function (res) {
      let ok = false;
      threw(function () {
        ok = w.agents.person(olga.dn).kind === 'person';
      });
      res.status(ok ? HttpStatus.OK : HttpStatus.BAD_REQUEST)
        .send(JSON.stringify({ ok: ok }));
    };
    const shapes = [['/admin-api/agents/create', /^\{"ok":false,"errors":/],
      ['/account-api/agent-delegations', /^\{"ok":false,"errors":/],
      ['/oauth2/token', /"error":"temporarily_unavailable"/],
      ['/scim/v2/Agents', /"status":"503"/]];
    for (const [path, shape] of shapes) {
      const got = await operation('POST', path, closed);
      note(got.status === HttpStatus.SERVICE_UNAVAILABLE &&
        shape.test(got.body) &&
        got.code === 'STS-CELL-0219' && got.body.indexOf('STS-') < 0,
      '7. ' + path + ' says that it is unavailable', JSON.stringify(got));
    }
    // More people than one question holds, and more rounds than there are.
    net.up = true;
    const properties = w.load('common/properties');
    const most = properties.CELL_PEOPLE_MAX;
    properties.CELL_PEOPLE_MAX = 1;
    const strangers = function (count, fresh) {
      let run = 0;
      return function (res) {
        run += 1;
        const code = threw(function () {
          for (let i = 0; i < count; i += 1) {
            w.agents.person('uid=nobody-' + (fresh ? run + '-' : '') + i +
              ',' + usersDn);
          }
        });
        res.status(HttpStatus.BAD_REQUEST).send(JSON.stringify({
          code: code }));
      };
    };
    const few = await operation('POST', '/admin-api/agents/create',
      strangers(2, false));
    note(few.status === HttpStatus.BAD_REQUEST && few.runs > 1,
      '7. more people than one question holds are asked for in the next',
      JSON.stringify(few));
    for (const [what, act] of [['too many', strangers(9, false)],
      ['others each time', strangers(1, true)]]) {
      const got = await operation('POST', '/admin-api/agents/create', act);
      note(got.status === HttpStatus.SERVICE_UNAVAILABLE &&
        got.code === 'STS-CELL-0219', '7. ' + what + ': whoever was not ' +
        'asked about is not said to be nobody', JSON.stringify(got));
    }
    properties.CELL_PEOPLE_MAX = most;
    net.up = false;
    for (const [body, status] of [
      ['{"active":false}', HttpStatus.SERVICE_UNAVAILABLE],
      ['{"decision":false}', HttpStatus.SERVICE_UNAVAILABLE],
      ['{"active":true}', HttpStatus.OK]]) {
      const res = response();
      people.run(async function () {
        await people.prepare(all);
        threw(() => w.agents.person(olga.dn));
        people.guard({ method: 'POST', path: '/oauth2/introspect' }, res,
          function () {
            res.status(HttpStatus.OK).send(body);
          }, false);
      });
      const got = await res.done;
      note(got.status === status, '7. after no answer, ' + body + ' is ' +
        status, JSON.stringify(got));
    }
    net.up = true;

    // --- 8.
    const through = function (req) {
      return new Promise(function (resolve) {
        const res = response();
        people.middleware()(Object.assign({ method: 'POST', headers: {},
          query: {}, path: '/oauth2/token' }, req), res, function () {
          resolve({ asking: people.asking(), used: gather() });
        });
      });
    };
    const token = ['e30', Buffer.from(JSON.stringify({ sts_agent: agent.urn,
      relationshipId: row })).toString('base64url'), 'x'].join('.');
    calls.length = 0;
    const bearer = await through({ headers: { authorization: 'Bearer ' +
      token } });
    note(bearer.asking && bearer.used.ok === true && calls.length === 1 &&
      bearer.used.facts.standing.join() === 'stands',
    '8. an agent\'s token: the people behind it were asked about',
    JSON.stringify({ calls: calls, used: bearer.used }).slice(0, 500));
    calls.length = 0;
    await through({ headers: { authorization: 'Bearer a.b.c' } });
    note(calls.length === 0, '8. anybody else\'s asks nobody');
    note(await people.run(async function () {
      await people.prepare(all);
      return w.agents.person(olga.dn).kind === 'person' &&
        new routing.CellRouting()
          .residentHere('default', 'uuid', olga.uuid) === false;
    }), '8. somebody answered for is not a resident');
    net.multi = false;
    calls.length = 0;
    const single = await through({ headers: { authorization: 'Bearer ' +
      token } });
    note(!single.asking && calls.length === 0,
      '8. a service of one cell asks nothing');
    note(authority.standing(party(w.alice)) === 'enabled',
      '8. and reads who is here as it did');
  });
}

module.exports = {
  name: 'agent_home_cell',
  describe: 'The people of an agent who are homed in another cell are ' +
            'judged by what their home says (#3259)',
  run: kit.child(main, 'agent-home-cell', 40)
};
