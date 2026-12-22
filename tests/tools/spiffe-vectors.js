// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/spiffe-vectors.js
//
// ---------------------------------------------------------------------------
// SPIFFE, AS NODE READS AND BUILDS IT (#444, phase 9, the `spiffe` slice):
// the vectors `rust/crates/sts-spiffe/tests/spiffe_vectors.rs` reads, run by
// `crypto-vectors.js` (`spiffe-node.json`).
//
//   ids         spiffe_id.ts over ids well and badly formed;
//   model       spiffe_model.ts: every refusal the model declares, every
//               method's allowed statuses, messages and documents held;
//   templates   spiffe_agent_path.ts: what parses, what it renders, and
//               the sentence of each refusal;
//   registry    spiffe_registry.ts: scripts of operations over a directory
//               held in memory, each step's answer, what was audited and
//               signalled, and the directory at the end;
//   patterns    the two `csvPatterns` settings: what a save refuses, and
//               what a pattern that compiles matches;
//   attestation node and workload attestation, in
//               `spiffe-attest-vectors.js`.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const LONG = 'a'.repeat(256);

const IDS = [
  '', 'spiffe://', 'spiffe:///x', 'spiffe://example.org',
  'spiffe://example.org/', 'spiffe://example.org/a', 'SPIFFE://example.org/a',
  'Spiffe://example.org/A/b.c-d_e', 'spiffe://Example.org/a',
  'spiffe://EXAMPLE', 'spiffe://exämple.org/a', 'spiffe://example.org/ä',
  'spiffe://example.org//a', 'spiffe://example.org/a//b',
  'spiffe://example.org/a/', 'spiffe://example.org/./a',
  'spiffe://example.org/../a', 'spiffe://example.org/.../a',
  'spiffe://user@example.org/a', 'spiffe://example.org:443/a',
  'spiffe://u:p@example.org/a', 'spiffe://example.org/a?b=c',
  'spiffe://example.org/a#b', 'spiffe://example.org?x', 'spiffe://a#b',
  'spiffe://example.org/%61', 'spiffe://example.org/a b',
  'spiffe://example.org/a\n', 'spiffe://example.org\n', ' spiffe://a/b',
  'spiffe://a/b ', 'https://example.org/a', 'spiffe:/example.org/a',
  'spiffe', 'é'.repeat(20), 'spiffe://' + LONG, 'spiffe://' +
  LONG.slice(1) + '/x', 'spiffe://a/' + 'b'.repeat(2036),
  'spiffe://a/' + 'b'.repeat(2037), 'spiffe://a/' + 'b/'.repeat(1100),
  'spiffe://example.org/spire', 'spiffe://example.org/spire/server',
  'spiffe://example.org/spire/server/x', 'spiffe://example.org/spire/agent',
  'spiffe://example.org/spire/agent/x',
  'spiffe://example.org/spire/agent/join_token/abc',
  'spiffe://example.org/Spire/server', 'spiffe://-_.', 'spiffe://1.2.3.4/a',
  'spiffe://[::1]/a', 'spiffe://a\u0000/b', 'spiffe://a\\b/c'
];

function idVectors(spiffeId) {
  const attempt = function (f) {
    try {
      return { value: f() };
    } catch (e) {
      return { error: e.message };
    }
  };
  const domains = ['example.org', ' example.org ', 'Example.Org', '', 'a/b',
                   'spiffe://example.org'];
  const paths = ['', '/a', 'a', ' /a/b ', '/a/', '/../x', 'a?b'];
  const pairs = [];
  domains.forEach(function (d) {
    paths.forEach(function (p) {
      pairs.push({ domain: d, path: p,
                   made: attempt(function () {
                     return spiffeId.make(d, p);
                   }),
                   agent: attempt(function () {
                     return spiffeId.agentId(d, p.replace(/\//g, ''), p);
                   }),
                   proto: spiffeId.fromProto({ trust_domain: d, path: p }) });
    });
  });
  return {
    parsed: IDS.map(function (id) {
      return { id: id, parsed: spiffeId.parse(id),
               reserved: spiffeId.isReservedPath(id),
               agent: spiffeId.isAgentId(id),
               server: spiffeId.isServerId(id),
               member: spiffeId.isMemberOf(id, ' EXAMPLE.org '),
               proto: spiffeId.toProto(id) };
    }),
    pairs: pairs,
    domains: domains.map(function (d) {
      return { domain: d, id: spiffeId.trustDomainId(d),
               server: attempt(function () {
                 return spiffeId.serverId(d);
               }) };
    })
  };
}

// A message object holding every field, each a value its type admits, and
// (with `wrong`) each one it does not.
function messageOf(facts, name, wrong, depth) {
  const out = {};
  facts.messages[name].fields.forEach(function (f, i) {
    let one;
    if (f.type.kind === 'message') {
      one = depth > 4 ? null : messageOf(facts, f.type.name, wrong,
                                         depth + 1);
    } else if (f.type.kind === 'enum') {
      const names = Object.keys((facts.enums[f.type.name] || {}).values ||
                                { X: 0 });
      one = wrong ? (i % 2 ? 'NO_SUCH' : 1.5) : (i % 2 ? names[0] : 1);
    } else {
      const good = { string: 's', bool: true, bytes: 'YQ==', float: 1.5,
                     double: 1, int32: 3, uint32: 4 }[f.type.scalar];
      one = wrong ? { x: 1 } : (good === undefined ? '-12' : good);
    }
    if (f.repeated) {
      one = wrong && i % 2 ? 'not a list' : [one, one];
    } else if (f.map) {
      one = wrong && i % 2 ? ['a'] : { k: one };
    }
    out[f.name] = one;
  });
  if (wrong) {
    out.unknown_field = 1;
  }
  return out;
}

function modelVectors(SpiffeModel, facts) {
  const refusals = [];
  Object.keys(facts.messages).forEach(function (message) {
    facts.messages[message].fields.forEach(function (f) {
      (f.refusals || []).forEach(function (r) {
        [undefined, r.method, 'NoSuchMethod'].forEach(function (method) {
          let answer;
          try {
            answer = SpiffeModel.refusal(message, f.name, r.when, method,
                                         'a {reason} & more');
          } catch (e) {
            answer = { error: e.message };
          }
          refusals.push({ message: message, field: f.name, when: r.when,
                          method: method === undefined ? null : method,
                          answer: answer });
        });
      });
    });
  });
  const statuses = [];
  const replies = [];
  facts.services.forEach(function (service) {
    service.methods.concat([{ name: 'NoSuch', response: 'NoSuch' }])
      .forEach(function (m) {
        const name = service.surface === 'server'
          ? service.name.split('.').pop() + '.' + m.name : m.name;
        const undeclared = [];
        for (let code = 0; code < 18; code++) {
          if (SpiffeModel.holdStatus(service.surface, name, code)) {
            undeclared.push(code);
          }
        }
        statuses.push({ surface: service.surface, name: name,
                        undeclared: undeclared });
        const bodies = facts.messages[m.response]
          ? [messageOf(facts, m.response, false, 0),
             messageOf(facts, m.response, true, 0)] : [];
        bodies.concat([{}, null, [], 'x']).forEach(function (reply) {
          replies.push({ surface: service.surface, name: name, reply: reply,
                         problems: SpiffeModel.holdReply(service.surface,
                                                         name, reply) });
        });
      });
  });
  const documents = [];
  const values = [null, 'x', 1, 1.5, true, [], {}, ['a'], [{}], [1]];
  facts.members.forEach(function (set) {
    [null, [], 'x', {}, { unknown: 1 }].forEach(function (doc) {
      documents.push({ id: set.id, doc: doc,
                       problems: SpiffeModel.members(set.id, doc) });
    });
    values.forEach(function (value, i) {
      const doc = {};
      set.list.forEach(function (member) {
        doc[member.name] = i === 0 && member.values
          ? member.values[0] : value;
      });
      documents.push({ id: set.id, doc: doc,
                       problems: SpiffeModel.members(set.id, doc, 'at') });
    });
  });
  return {
    refusals: refusals, statuses: statuses, replies: replies,
    documents: documents,
    unimplemented: Object.entries(SpiffeModel.notImplemented()),
    registries: Object.keys(facts.registries).map(function (id) {
      return { id: id, values: SpiffeModel.registry(id) };
    })
  };
}

const TEMPLATES = [
  '', 'plain', '/{{ .PluginName }}/{{ .Fingerprint }}',
  '/{{ .PluginName }}/{{ .SVIDPathTrimmed }}', '{{ .Subject.CommonName }}',
  '{{.Subject.Organization}}', '{{ .Missing }}', '{{ .Subject.No }}',
  '{{ .Nothing }}', '{{ .Nothing.x }}', '{{ . }}', '{{ .Count }}',
  '{{ .Half }}', '{{ .Yes }}', '{{ .URISanSelectors.k-1 }}',
  '{{ .Organization.length }}', '{{ .PluginName.length }}',
  'a {{- .PluginName -}} b', 'a  {{-  .PluginName  -}}  b',
  'a {{-.PluginName}} b', 'a {{ .PluginName-}} b', '{{ - }}', '{{-  -}}',
  '{{ }}', '{{}}', '{{ .A', '}} {{', '{{ .PluginName }} }}',
  '{{ .PluginName | upper }}', '{{ .PluginName | upper | lower }}',
  '{{ upper .PluginName }}', '{{ "a|b" | upper }}', '{{ `raw "x"` }}',
  '{{ "esc\\n\\u0041\\"" | quote }}', '{{ "bad\\q" }}', '{{ "open }}',
  '{{ "a" "b" }}', '{{ .PluginName .Count }}', '{{ | upper }}',
  '{{ upper | }}', '{{ .PluginName || upper }}', '{{ if .Yes }}x{{ end }}',
  '{{ range .Organization }}x{{ end }}', '{{ $x := 1 }}', '{{ .a.(b) }}',
  '{{ printf "%s" .PluginName }}', '{{ upper lower .PluginName }}',
  '{{ 42 }}', '{{ -7 }}', '{{ -0 }}', '{{ 007 }}', '{{ 1.5 }}',
  '{{ trunc 3 .Fingerprint }}', '{{ trunc -3 .Fingerprint }}',
  '{{ trunc 0 .Fingerprint }}', '{{ trunc 99 .Fingerprint }}',
  '{{ trunc "2" .Fingerprint }}', '{{ trunc "x" .Fingerprint }}',
  '{{ trimPrefix "x509" .PluginName }}', '{{ trimPrefix "" .PluginName }}',
  '{{ trimSuffix "pop" .PluginName }}', '{{ trimSuffix "" .PluginName }}',
  '{{ trimAll "xp" .PluginName }}', '{{ trimAll "" .PluginName }}',
  '{{ .Spaced | trim | quote }}', '{{ .Spaced | nospace }}',
  '{{ replace "0" "-" .Fingerprint }}', '{{ replace "" "-" "abc" }}',
  '{{ replace "a" .PluginName }}', '{{ sha1sum .PluginName }}',
  '{{ sha256sum .PluginName }}', '{{ b64enc .Spaced }}',
  '{{ b32enc .PluginName }}', '{{ b32enc "" }}', '{{ b32enc "abcde" }}',
  '{{ base "/a/b/" }}', '{{ base "///" }}', '{{ base "" }}',
  '{{ base "abc" }}', '{{ lower }}', '{{ trimPrefix "a" }}',
  '{{ upper .Organization }}', '{{ lower .Subject }}', '{{ upper .Nothing }}',
  '{{ "ünïcode" | upper }}', '{{ " stray }}{{ .PluginName }}',
  '{{ .PluginName " }}', '{{ a" b }}', '{{ ./x }}', '{{ .-a }}',
  '{{ .Subject. }}', '{{ .. }}', '{{ "a" | .PluginName }}', '{{\n.Count\n}}'
];

const TEMPLATE_DATA = {
  PluginName: 'x509pop', Fingerprint: '00ff10ab', SVIDPathTrimmed: 'a/b/c',
  Subject: { CommonName: 'agent one', Organization: ['A', 'B c'] },
  Organization: ['X', null, ['Y', 'Z']], Nothing: null, Count: 12, Half: 0.5,
  Yes: true, Spaced: '\ufeff a  b\t\u00a0', URISanSelectors: { 'k-1': 'v' }
};

function templateVectors(AgentPathTemplate) {
  return { data: TEMPLATE_DATA, cases: TEMPLATES.map(function (text) {
    let template;
    try {
      template = new AgentPathTemplate(text);
    } catch (e) {
      return { text: text, refused: e.message };
    }
    try {
      return { text: text, rendered: template.execute(TEMPLATE_DATA) };
    } catch (e) {
      return { text: text, failed: e.message };
    }
  }) };
}

const NOW = Date.UTC(2026, 11, 22, 10, 20, 30);
const TD = 'example.org';
const idOf = function (p) {
  return 'spiffe://' + TD + p;
};
const SERVER = idOf('/spire/server');
const AGENT = idOf('/spire/agent/join_token/a');

function sel(text) {
  const cut = text.indexOf(':');
  return { type: text.slice(0, cut), value: text.slice(cut + 1) };
}

function entry(p, parent, selectors, more) {
  return Object.assign({ spiffeId: p.indexOf(':') > 0 ? p : idOf(p),
                         parentId: parent,
                         selectors: selectors.map(sel) }, more || {});
}

const RAW = function (id, spiffe, selectors, more) {
  return { op: 'putEntry', id: id, attributes: Object.assign({
    cn: [id], spiffeid: [spiffe], spiffeparentid: [SERVER],
    spiffeselector: selectors }, more || {}) };
};

const SCRIPTS = [
  { name: 'entries', maxEntries: 100, maxAgents: 10, steps: [
    { op: 'create', record: entry('/a', SERVER, ['unix:uid:1']),
      origin: 'admin', actor: 'alice' },
    { op: 'create', record: entry('/B', SERVER, ['unix:uid:1', 'k8s:ns:x'],
      { id: 'given', dnsNames: [' a.example ', '', 'B.example'],
        federatesWith: ['Other.ORG', ' '], hint: 'internal', admin: true,
        downstream: true, storeSvid: true, x509SvidTtl: 60, jwtSvidTtl: 61,
        expiresAt: 4102444800, origin: 'forged', revisionNumber: 9,
        svidsIssued: 8, lastSvidAt: 'kept' }), origin: 'grpc', actor: '' },
    { op: 'create', record: entry('/a', SERVER, ['unix:uid:2'],
      { id: 'given' }), origin: 'admin', actor: 'alice' },
    { op: 'create', record: entry('/a', AGENT, [], { id: ' dup ' }),
      origin: 'admin', actor: 'alice' },
    { op: 'create', record: entry('/spire/x', '', [' : ', 'unix:']),
      origin: 'admin', actor: '' },
    { op: 'create', record: entry('spiffe://other.org/x',
      'spiffe://other.org/y', ['unix:uid:1']), origin: 'admin', actor: '' },
    { op: 'create', record: entry('nonsense:x', 'spiffe://Bad/', []),
      origin: 'admin', actor: '' },
    { op: 'entries' },
    { op: 'entry', id: ' given ' }, { op: 'entry', id: 'none' },
    { op: 'entry', id: '' },
    { op: 'update', id: 'given', changes: { hint: '', admin: false,
      selectors: [sel('unix:uid:7')], id: 'other', origin: 'x',
      svidsIssued: 99, revisionNumber: 50 }, actor: 'bob' },
    { op: 'update', id: 'given', changes: { spiffeId: idOf('/spire/a') },
      actor: 'bob' },
    { op: 'update', id: 'none', changes: {}, actor: 'bob' },
    { op: 'issued', id: 'given' }, { op: 'issued', id: 'given' },
    { op: 'issued', id: 'none' }, { op: 'entry', id: 'given' },
    { op: 'for', id: ' ' + idOf('/a') + ' ' },
    { op: 'workload', selectors: ['unix:uid:1', 'unix:uid:7'], parent: '' },
    { op: 'workload', selectors: ['unix:uid:1'], parent: SERVER },
    { op: 'workload', selectors: [], parent: ' ' + AGENT + ' ' },
    { op: 'delete', id: 'dup', actor: 'carol' },
    { op: 'delete', id: 'given', actor: '' },
    { op: 'delete', id: 'given', actor: '' },
    { op: 'entries' }
  ] },
  { name: 'raw entries', maxEntries: 5, maxAgents: 10, steps: [
    RAW('r1', idOf('/z'), ['garbage', 'unix:uid:1', ' k8s:a ', ':x', 'y:'],
        { spiffex509svidttl: ['12abc'], spiffeadmin: ['tRuE'],
          spiffejwtsvidttl: ['x'], spiffeentryexpiresat: ['1'],
          spiffesvidsissued: ['-3'], description: ['mine'] }),
    RAW('r2', idOf('/Z'), [], { spiffeentryid: ['named'],
        spiffecreatedat: ['20200101000000Z'] }),
    RAW('r3', idOf('/y_1'), ['transport:tcp']),
    RAW('r4', '', ['unix:uid:0']),
    { op: 'entries' }, { op: 'answers', id: 'r1' },
    { op: 'answers', id: 'r2' }, { op: 'answers', id: 'r3' },
    { op: 'workload', selectors: ['unix:uid:1', 'transport:tcp'],
      parent: '' },
    { op: 'issued', id: 'r1' }, { op: 'entry', id: 'r1' },
    { op: 'gone', id: 'r3', actor: 'cn=x' }, { op: 'gone', id: 'r4',
                                             actor: '' },
    { op: 'create', record: entry('/one', SERVER, []), origin: 'admin',
      actor: '' },
    { op: 'create', record: entry('/two', SERVER, []), origin: 'admin',
      actor: '' },
    { op: 'create', record: entry('/three', SERVER, []), origin: 'admin',
      actor: '' },
    { op: 'create', record: entry('/four', SERVER, []), origin: 'admin',
      actor: '' }
  ] },
  { name: 'product', product: true, maxEntries: 9, maxAgents: 10, steps: [
    { op: 'create', record: entry('/a', SERVER, []), origin: 'admin',
      actor: '' },
    { op: 'create', record: entry('/a', SERVER, ['transport:tcp',
      'Endpoint:x']), origin: 'admin', actor: '' },
    { op: 'create', record: entry('/spire/a', SERVER, []), origin: 'admin',
      actor: '' },
    { op: 'create', record: entry('/a', SERVER, ['peer:10.0.0.1']),
      origin: 'admin', actor: '' },
    RAW('p1', idOf('/p'), ['transport:tcp']),
    RAW('p2', idOf('/q'), ['unix:uid:1']),
    { op: 'answers', id: 'p1' }, { op: 'answers', id: 'p1' },
    { op: 'answers', id: 'p2' }, { op: 'seed' }, { op: 'entries' }
  ] },
  { name: 'authorized', maxEntries: 100, maxAgents: 10, steps: [
    { op: 'attest', id: AGENT, info: { attestationType: 'probe',
      selectors: [sel('probe:rack:1'), sel('probe:zone:b')] } },
    { op: 'create', record: entry('/under', AGENT, ['unix:uid:1'],
      { id: 'under' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/grandchild', idOf('/under'),
      ['unix:uid:2'], { id: 'grandchild' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/a-great', idOf('/grandchild'),
      ['unix:uid:2'], { id: 'great' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/other', idOf('/spire/agent/x/b'),
      ['unix:uid:3'], { id: 'other' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/rack', SERVER, ['probe:rack:1'],
      { id: 'alias' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/rack-c', SERVER, ['probe:rack:1',
      'probe:zone:c'], { id: 'notalias' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/under-rack', idOf('/rack'),
      ['unix:uid:4'], { id: 'underalias' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/everyone', SERVER, [],
      { id: 'empty' }), origin: 't', actor: '' },
    { op: 'create', record: entry('/expired', AGENT, ['unix:uid:5'],
      { id: 'expired', expiresAt: 1 }), origin: 't', actor: '' },
    { op: 'create', record: entry('/loop', idOf('/loop'), ['unix:uid:5'],
      { id: 'loop' }), origin: 't', actor: '' },
    { op: 'authorized', id: AGENT }, { op: 'authorized', id: ' ' },
    { op: 'authorized', id: idOf('/spire/agent/x/b') },
    { op: 'authorized', id: idOf('/spire/agent/none') },
    { op: 'authorized', id: SERVER }
  ] },
  { name: 'agents', maxEntries: 5, maxAgents: 2, steps: [
    { op: 'attest', id: 'spiffe://example.org/spire/agent/t/1', info: {} },
    { op: 'attest', id: 'spiffe://example.org/spire/agent/t/2', info: {
      attestationType: 'x509pop', canReattest: true, svidHash: 'abc',
      expiresAt: 123, selectors: [sel('x:y'), { type: 'z' }] } },
    { op: 'attest', id: 'spiffe://example.org/spire/agent/t/2',
      info: { attestationType: 'x509pop' } },
    { op: 'ban', id: 'spiffe://example.org/spire/agent/t/1', banned: true,
      actor: 'alice' },
    { op: 'attest', id: 'spiffe://example.org/spire/agent/t/1', info: {} },
    { op: 'ban', id: 'none', banned: true, actor: 'alice' },
    { op: 'agents' },
    { op: 'attest', id: 'spiffe://example.org/spire/agent/t/3', info: {} },
    { op: 'agents' },
    { op: 'ban', id: 'spiffe://example.org/spire/agent/t/3', banned: true,
      actor: 'alice' },
    { op: 'ban', id: 'spiffe://example.org/spire/agent/t/3', banned: false,
      actor: '' },
    { op: 'agent', id: ' spiffe://example.org/spire/agent/t/3 ' },
    { op: 'removeAgent', id: 'spiffe://example.org/spire/agent/t/3',
      actor: 'bob' },
    { op: 'removeAgent', id: 'none', actor: 'bob' }, { op: 'agents' }
  ] },
  { name: 'seed', maxEntries: 2, maxAgents: 2, steps: [
    { op: 'seed' }, { op: 'entries' }, { op: 'seed' } ] }
];

function runScript(at, script) {
  const { SpiffeRegistry } = at('spiffe/spiffe_registry');
  const errorCodes = at('common/error_codes');
  const signals = at('ssf/account_signals');
  const events = [];
  let made = 0;
  let seconds = 0;
  const registry = new SpiffeRegistry(Object.assign(
    SpiffeRegistry.defaultDeps(), {
      config: { value: function (key) {
        return script[key.replace('spiffe.', '')];
      } },
      mode: {
        registersUnidentifyingEntries: function () {
          return !script.product;
        },
        seedsDemoData: function () {
          return !script.product;
        }
      },
      crypto: { randomBytes: function (n) {
        made += 1;
        return Buffer.alloc(n, made);
      }, digest: at('common/crypto').digest },
      audit: { audit: function (row) {
        events.push({ audit: row });
      } },
      stats: { recordCredentialStatus: function (id, status, more) {
        events.push({ status: status, id: id, reason: more.reason });
      } }
    }));
  // Each step is a second after the one before, so "last seen" orders.
  registry.generalizedTime = function () {
    return SpiffeRegistry.prototype.generalizedTime.call(registry,
      NOW + seconds * 1000);
  };
  const entries = new Map();
  const agents = new Map();
  const holder = function (map, ou) {
    return {
      all: function () {
        return Array.from(map.values());
      },
      read: function (id) {
        return map.get(id) || null;
      },
      write: function (id, attributes) {
        map.set(id, { dn: 'cn=' + id + ',ou=' + ou, attributes: attributes,
                      createdAt: 'C', modifiedAt: 'M' });
        return true;
      },
      remove: function (id) {
        map.delete(id);
      },
      count: function () {
        return map.size;
      }
    };
  };
  const e = holder(entries, 'entries');
  const g = holder(agents, 'agents');
  registry.setDirectory({
    allEntries: e.all, readEntry: e.read, writeEntry: e.write,
    deleteEntry: e.remove, countEntries: e.count, allAgents: g.all,
    readAgent: g.read, writeAgent: g.write, deleteAgent: g.remove,
    countAgents: g.count
  });
  const realSignal = signals.credentialChanged;
  const realNow = Date.now;
  signals.credentialChanged = function (change) {
    events.push({ signal: change });
  };
  Date.now = function () {
    return NOW + seconds * 1000;
  };
  const answered = function (result) {
    return Object.assign({ code: errorCodes.codeOf(result) || '' }, result);
  };
  const run = {
    create: function (s) {
      return answered(registry.createEntry(s.record, s.origin, TD, s.actor));
    },
    update: function (s) {
      return answered(registry.updateEntry(s.id, s.changes, TD, s.actor));
    },
    delete: function (s) {
      return answered(registry.deleteEntry(s.id, s.actor));
    },
    gone: function (s) {
      const held = entries.get(s.id);
      entries.delete(s.id);
      registry.noteEntryRemovedOutside(held, s.actor);
      return null;
    },
    putEntry: function (s) {
      e.write(s.id, s.attributes);
      return null;
    },
    issued: function (s) {
      registry.noteSvidIssued(s.id);
      return null;
    },
    entry: function (s) {
      return registry.entryById(s.id);
    },
    entries: function () {
      return registry.allEntries();
    },
    for: function (s) {
      return registry.entriesForSpiffeId(s.id);
    },
    workload: function (s) {
      return registry.entriesForWorkload(s.selectors.map(sel), s.parent);
    },
    authorized: function (s) {
      return registry.entriesAuthorizedFor(s.id, TD).map(function (one) {
        return one.id;
      });
    },
    answers: function (s) {
      return registry.answersWorkloads(registry.entryById(s.id));
    },
    attest: function (s) {
      return registry.recordAttestation(s.id, s.info);
    },
    ban: function (s) {
      return answered(registry.setAgentBanned(s.id, s.banned, s.actor));
    },
    removeAgent: function (s) {
      return answered(registry.deleteAgent(s.id, s.actor));
    },
    agents: function () {
      return registry.allAgents();
    },
    agent: function (s) {
      return registry.agentById(s.id);
    },
    seed: function () {
      return registry.seed(TD);
    }
  };
  try {
    const steps = script.steps.map(function (step) {
      seconds += 1;
      const answer = run[step.op](step);
      return { step: step, answer: JSON.parse(JSON.stringify(
        answer === undefined ? null : answer)),
               events: JSON.parse(JSON.stringify(events.splice(0))) };
    });
    return { name: script.name, product: !!script.product,
             maxEntries: script.maxEntries, maxAgents: script.maxAgents,
             now: NOW, steps: steps,
             entries: e.all(), agents: g.all() };
  } finally {
    signals.credentialChanged = realSignal;
    Date.now = realNow;
  }
}

function registryVectors(at) {
  const registry = at('spiffe/spiffe_registry');
  return {
    scripts: SCRIPTS.map(function (script) {
      return runScript(at, script);
    }),
    selectors: ['a:b', ' a:b ', 'a:b:c', ':b', 'a:', 'a', '', ':', 'a: ',
                'a :b', '\ufeffa:b'].map(function (text) {
      const one = registry.parseSelector(text);
      return { text: text, parsed: one,
               written: one ? registry.selectorText(one) : '' };
    }),
    names: ['', AGENT, 'é'].map(function (id) {
      return { id: id, cn: registry.agentCnFor(id) };
    })
  };
}

const PATTERNS = [
  '^agent[0-9]+\\.internal$', '^[a-z0-9-]+\\.example\\.com$', '(a+)+',
  '^(a+)+\\.example\\.com$', '(x|xy)*', '(a|b)c', '((a|b)c)+', '(a?)+',
  '(ab)+', '(ab)+c*', '((ab)+)?', '([a-z]+)*', '([a-z])*', '[(+]+', '(a)\\1',
  '\\k<x>', '\\\\1', 'a'.repeat(256), 'a'.repeat(257), '([a-z', '(a',
  'a)', '*a', 'a**', 'a+?', 'a+??', '^*', '(?:)*', 'a{2,1}', 'a{2}{3}',
  'a{,3}', 'a{x}', 'a{', '{', '}', ']', '[]', '[^]', '[]a]', '[^]a]',
  '[z-a]', '[a-\\d]', '[\\d-z]', '[+--]', '[a&&b]', '[a~~b]', '[[a]',
  '[\\]]', '[\\b]', '[^a-c]', '[-a]', '[a-]', '\\', 'a\\', '\\d', '\\D',
  '\\w', '\\W', '\\s', '\\S', '\\bx\\b', '\\t', '\\x41', '\\x4', '\\u0041',
  '\\u00zz', '\\A', '\\z', '\\pL', '\\-', '\\/', '\\.', '.', '.*a.*b',
  '.*.*', '(.*)(.*)', '.*(?:.*)', '.{1,2}.?', '.+[.].+', '(?<n>a)', '(?<>a)',
  '(?<1>a)', '(?P<n>a)', '(?', '(?i)a', '^$', '$^', '|', 'a|', '(|a)',
  'x|^y$', '^(?:agent|node)-[0-9]{1,3}\\.example$', 'example\\.org$', 'é',
  '^.$', '#a b', 'a&b', '~', '(?:a{1,3}){2}'
];
const SUBJECTS = [
  '', 'a', 'b', 'ab', 'A', 'x', 'y', 'z', 'n', 'pL', '-', '--', '+', '/',
  '.', '1', '\u0661', '\n', '\u2028', '\u0085', '\ufeff', ' ', '\b', '\t',
  'é', '{', '}', '[', ']', '[]', 'a]', '&', 'a&b', '~', '#a b', 'a{,3}',
  'a{x}', 'aaaa', 'agent12.internal', 'agent12.internal\n', 'x4', 'u00zz',
  'node-7.example', 'evil.example.org', 'example.org.evil', '\\1', 'aa',
  'a-b.example.com', 'x y'
];

function patternVectors(at) {
  const config = at('common/config');
  const DNS = 'spiffe.httpChallengeAllowedDnsPatterns';
  const IDS = 'spiffe.dockerSigstoreAllowedIdentities';
  const saves = [];
  PATTERNS.concat(['', ' , ,', 'a.b,(a+)+', '=(a+)+', 'x=y', 'a=b=(c|d)*',
                   '(a|b)*=x', 'https://i.example=^[a-z]+@example\\.com$',
                   'a\\1=b'])
    .forEach(function (text) {
      [DNS, IDS].forEach(function (key) {
        [text, [text]].forEach(function (raw) {
          saves.push({ key: key, raw: raw,
                       problem: config.checkOverride(key, raw) || null });
        });
      });
    });
  const matches = PATTERNS.map(function (text) {
    try {
      const re = new RegExp(text);
      return { text: text, matched: SUBJECTS.filter(function (s) {
        return re.test(s);
      }) };
    } catch (e) {
      return { text: text, matched: null, why: e.message };
    }
  });
  return { saves: saves, subjects: SUBJECTS, matches: matches };
}

async function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const facts = at('common/model_tables').file('spiffe.json');
  return {
    ids: idVectors(at('spiffe/spiffe_id')),
    model: modelVectors(at('spiffe/spiffe_model'), facts),
    templates: templateVectors(at('spiffe/spiffe_agent_path')
      .AgentPathTemplate),
    registry: registryVectors(at),
    patterns: patternVectors(at),
    attestation: await require('./spiffe-attest-vectors.js').build(ROOT),
    authority: await require('./spiffe-authority-vectors.js').build(ROOT)
  };
}

module.exports = { build: build };
