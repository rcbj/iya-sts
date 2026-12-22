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
//               the sentence of each refusal.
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

function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const facts = at('common/model_tables').file('spiffe.json');
  return {
    ids: idVectors(at('spiffe/spiffe_id')),
    model: modelVectors(at('spiffe/spiffe_model'), facts),
    templates: templateVectors(at('spiffe/spiffe_agent_path')
      .AgentPathTemplate)
  };
}

module.exports = { build: build };
