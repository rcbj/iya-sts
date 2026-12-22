// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/wstrust-vectors.js
//
// ---------------------------------------------------------------------------
// WS-TRUST, AS NODE BUILDS AND READS IT (#444, phase 7, the `ws-trust`
// slice): the vectors `rust/crates/sts-ws-trust/tests/wstrust_vectors.rs`
// reads, run by `crypto-vectors.js` (`wstrust-node.json`).
//
//   model         every vocabulary's values, by every flag any term
//                 carries; every message's writers' order (the attributes
//                 and the children, given in REVERSE); the children each
//                 flag marks; the parameter sets;
//   problems      a document written from each message of the model, then
//                 broken one way at a time, and what WsModel.problems()
//                 says of each;
//   capabilities  the document over every combination of the four flags,
//                 and the schema.
//
// The cases are read off the model rather than listed, so a message or a
// flag it gains is a case with no change here. A builder is a tool, not
// service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

function flagsOf(rows) {
  const out = {};
  rows.forEach(function (row) {
    Object.keys(row).forEach(function (key) {
      out[key] = true;
    });
  });
  return Object.keys(out);
}

// An element written from the model: its attributes, and its children in
// order, a child that is itself a message written the same way. `edit`
// changes the outermost one's parts before they are joined.
function write(tables, id, prefix, edit, depth) {
  const message = tables.messages[id];
  const ns = message.namespaces !== undefined
    ? tables.vocabularies[message.namespaces].terms[0].value
    : String(message.xmlns || '');
  const parts = {
    ns: ns,
    name: message.element,
    attributes: message.attributes.filter(function (a) {
      return a.written !== false;
    }).map(function (a) {
      return [a.xml, a.fixed !== undefined ? String(a.fixed) : 'v'];
    }),
    children: message.elements.filter(function (e) {
      return e.written !== false;
    }).map(function (e, i) {
      if (e.message && depth < 6) {
        return write(tables, e.message, prefix + i, null, depth + 1);
      }
      return '<c:' + e.xml + ' xmlns:c="' + (e.xmlns || ns) + '"/>';
    })
  };
  if (edit) {
    edit(parts, message);
  }
  return '<' + prefix + ':' + parts.name + ' xmlns:' + prefix + '="' +
    parts.ns + '" xmlns:wsu="urn:wsu" xmlns:xsi="urn:xsi"' +
    parts.attributes.map(function (a) {
      return ' ' + a[0] + '="' + a[1] + '"';
    }).join('') + '>' + parts.children.join('') + '</' + prefix + ':' +
    parts.name + '>';
}

const EDITS = {
  whole: null,
  'another namespace': function (p) {
    p.ns = 'urn:another';
  },
  'another element': function (p) {
    p.name = 'Another';
  },
  'an undeclared attribute': function (p) {
    p.attributes.push(['Undeclared', 'x']);
  },
  'no attributes': function (p) {
    p.attributes = [];
  },
  'other values': function (p) {
    p.attributes.forEach(function (a) {
      a[1] = 'other &amp; &quot;more&quot;';
    });
  },
  'no children': function (p) {
    p.children = [];
  },
  'children reversed': function (p) {
    p.children.reverse();
  },
  'children twice': function (p) {
    p.children = p.children.concat(p.children);
  },
  'an unknown child': function (p) {
    p.children.splice(1, 0, 'text<Unknown/>');
  },
  'a child it does not write': function (p, message) {
    message.elements.forEach(function (e) {
      if (e.written === false) {
        p.children.push('<c:' + e.xml + ' xmlns:c="' +
                        (e.xmlns || p.ns) + '"/>');
      }
    });
  },
  'the other names': function (p, message) {
    message.elements.forEach(function (e) {
      (e.or || []).forEach(function (name) {
        p.children.push('<c:' + name + ' xmlns:c="' +
                        (e.xmlns || p.ns) + '"/>');
      });
    });
  }
};

function modelVectors(WsModel, tables) {
  const NS = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
  const vocabularies = Object.keys(tables.vocabularies).map(function (id) {
    const one = tables.vocabularies[id];
    const flags = flagsOf(one.terms);
    return {
      id: id,
      terms: one.terms.map(function (t) {
        return { name: t.name, value: WsModel.term(id, t.name),
                 relative: one.relative === true
                   ? WsModel.relative(id, t.name, NS) : null };
      }),
      all: WsModel.terms(id),
      flags: flags.map(function (flag) {
        const value = one.terms.find(function (t) {
          return t[flag] !== undefined;
        })[flag];
        return { flag: flag, value: value, marked: WsModel.terms(id, flag),
                 having: WsModel.terms(id, flag, value) };
      })
    };
  });
  const messages = Object.keys(tables.messages).map(function (id) {
    const one = tables.messages[id];
    const values = {};
    const some = {};
    one.attributes.slice(0).reverse().forEach(function (a, i) {
      if (a.written !== false) {
        values[a.name] = a.name + ' é&<>"\'';
        some[a.name] = i % 2 ? '' : 'x';
      }
    });
    const parts = {};
    one.elements.slice(0).reverse().forEach(function (e) {
      if (e.written !== false) {
        parts[e.name] = '<' + e.name + '/>';
      }
    });
    return {
      id: id,
      values: Object.entries(values), attributes:
        WsModel.attributes(id, values),
      some: Object.entries(some), someAttributes:
        WsModel.attributes(id, some),
      none: WsModel.attributes(id, {}),
      parts: Object.entries(parts), children: WsModel.children(id, parts),
      flags: flagsOf(one.elements).map(function (flag) {
        return { flag: flag, names: WsModel.childNames(id, flag) };
      })
    };
  });
  const params = Object.keys(tables.params).map(function (id) {
    return {
      id: id, all: WsModel.params(id),
      each: tables.params[id].params.map(function (p) {
        return { name: p.name, wire: WsModel.param(id, p.name).wire };
      }),
      uses: ['read', 'echoed', 'none'].map(function (use) {
        return { use: use, names: WsModel.params(id, use) };
      })
    };
  });
  return { namespace: NS, vocabularies: vocabularies, messages: messages,
           params: params };
}

// XmlModel's own problems(), because WsModel's takes no declarations: only
// its hold() passes a fragment's on.
function problemVectors(model, tables) {
  const out = [];
  const add = function (id, name, xml, declarations) {
    out.push({ id: id, name: name, xml: xml,
               declarations: declarations ? Object.entries(declarations)
                 : null,
               problems: model.problems(id, xml, declarations) });
  };
  Object.keys(tables.messages).forEach(function (id) {
    Object.keys(EDITS).forEach(function (name) {
      add(id, name, write(tables, id, 'a', EDITS[name], 0));
    });
  });
  const lifetime = tables.messages['wst.Lifetime'] ? 'wst.Lifetime'
    : Object.keys(tables.messages)[0];
  const whole = write(tables, lifetime, 'a', null, 0);
  add(lifetime, 'empty', '');
  add(lifetime, 'text', 'not XML');
  add(lifetime, 'unclosed', whole.slice(0, -5));
  add(lifetime, 'no namespace',
      '<' + tables.messages[lifetime].element + '/>');
  const fragment = whole.replace(/ xmlns:a="[^"]*"/, '');
  const ns = whole.match(/ xmlns:a="([^"]*)"/)[1];
  add(lifetime, 'fragment', fragment, { a: ns, b: 'urn:b?x=1&y="2"' });
  add(lifetime, 'fragment after text', ' text ' + fragment, { a: ns });
  add(lifetime, 'fragment, another namespace', fragment, { a: 'urn:x' });
  add(lifetime, 'an empty fragment', '', { a: ns });
  return out;
}

function capabilityVectors(Capabilities) {
  const out = [];
  const places = [
    ['https://sts.example', 'https://sts.example'],
    ['https://sts.example/realm/acme//', 'urn:a&b:"it\'s"<x>'],
    ['', '']
  ];
  for (let bits = 0; bits < 16; bits++) {
    const flags = { acceptKerberos: !!(bits & 1),
                    issueKerberos: !!(bits & 2),
                    acceptClientCertificate: !!(bits & 4),
                    verifiesCredentials: !!(bits & 8) };
    places.forEach(function (p) {
      out.push({ base: p[0], issuer: p[1], flags: flags,
                 document: Capabilities.document(p[0], p[1], flags) });
    });
  }
  return { documents: out, schema: Capabilities.schema() };
}

function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const tables = { vocabularies: {}, messages: {}, params: {} };
  const ModelTables = at('common/model_tables');
  ['ws.json', 'saml.json'].forEach(function (file) {
    const one = ModelTables.file(file);
    Object.keys(tables).forEach(function (key) {
      Object.assign(tables[key], one[key] || {});
    });
  });
  const WsModel = at('ws-trust/ws_model');
  const XmlModel = at('common/xml_model');
  const model = new XmlModel(['ws.json', 'saml.json'], 'ws');
  return { model: modelVectors(WsModel, tables),
           problems: problemVectors(model, tables),
           capabilities:
             capabilityVectors(at('ws-trust/wstrust_capabilities')) };
}

module.exports = { build: build };
