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
//                 and the schema;
//   metadata      the WSDL with each flag turned from all off and from all
//                 on, and over every combination of the answers' protection;
//                 the suite's schema; and liveFlags() with the settings, the
//                 mode and the encryption certificate it reads replaced;
//   mex           POST /sts/mex over both SOAP versions, both addressing
//                 namespaces, each narrowing, and requests that are not one.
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

const PLACES = [
  ['https://sts.example', 'https://sts.example'],
  ['https://sts.example/realm/acme//', 'urn:a&b:"it\'s"<x>']
];
const SWITCHES = ['acceptKerberos', 'issueKerberos',
                  'acceptClientCertificate', 'verifiesCredentials',
                  'decryptsRequests', 'readsBasic256', 'signsResponses',
                  'encryptsBeforeSigning', 'encryptsSignature',
                  'responseEncryptionOn', 'advertiseEndpointIdentity'];
const SUITES = ['', 'basic256sha256', 'iya'];

function flagsWith(on, over) {
  const out = { responseSuite: '', encryptionCertificate: 'TUlJ+/A=' };
  SWITCHES.forEach(function (name) {
    out[name] = on;
  });
  return Object.assign(out, over);
}

function documentVectors(Metadata) {
  const out = [];
  const add = function (place, flags) {
    out.push({ base: place[0], issuer: place[1], flags: flags,
               document: Metadata.document(place[0], place[1], flags) });
  };
  [false, true].forEach(function (on) {
    PLACES.forEach(function (place) {
      add(place, flagsWith(on, {}));
    });
    SWITCHES.forEach(function (name) {
      add(PLACES[0], flagsWith(on, { [name]: !on }));
    });
  });
  // An identity that is advertised with no certificate to advertise.
  add(PLACES[0], flagsWith(true, { encryptionCertificate: '' }));
  SUITES.forEach(function (suite) {
    for (let bits = 0; bits < 16; bits++) {
      add(PLACES[0], flagsWith(false, {
        responseSuite: suite, signsResponses: !!(bits & 1),
        encryptsBeforeSigning: !!(bits & 2), encryptsSignature: !!(bits & 4),
        responseEncryptionOn: !!(bits & 8) }));
    }
  });
  return out;
}

// liveFlags() with what it reads replaced for the length of the call: the
// settings, the three questions of the mode, and the realm's certificates.
function liveVectors(at, Metadata) {
  const config = at('common/config');
  const mode = at('common/mode');
  const helpers = at('common/helpers');
  const WsEncryption = at('ws-trust/ws_encryption');
  const realValue = config.value;
  const own = helpers.ownXmlEncryptionCertificates();
  const rsaPem = String(own[0].certPem);
  const settings = ['wstrust.acceptKerberos', 'wstrust.issueKerberos',
                    'wstrust.acceptClientCertificate',
                    'wstrust.acceptEncryptedElements',
                    'wstrust.advertiseEndpointIdentity',
                    'wstrust.signResponse', 'wstrust.encryptSignature',
                    'wstrust.encryptResponse'];
  const questions = ['verifiesCredentials', 'usesBrokenAlgorithms',
                     'allowsLegacyHashes'];
  const kept = questions.map(function (name) {
    return mode[name];
  });
  const keptOwn = helpers.ownXmlEncryptionCertificates;
  const out = [];
  const run = function (on, turned, order, cipher, transport, pem) {
    const facts = { order: order };
    settings.concat(questions).forEach(function (name) {
      facts[name] = name === turned ? !on : on;
    });
    const values = { 'wstrust.responseProtectionOrder': order,
                     'wstrust.encryptionAlgorithm': cipher,
                     'wstrust.keyTransportAlgorithm': transport };
    settings.forEach(function (name) {
      values[name] = facts[name];
    });
    config.value = function (key) {
      return key in values ? values[key]
        : realValue.apply(config, arguments);
    };
    questions.forEach(function (name) {
      mode[name] = function () {
        return facts[name];
      };
    });
    helpers.ownXmlEncryptionCertificates = function () {
      return pem === null ? [] : [{ certPem: pem }];
    };
    facts.cipher = WsEncryption.effectiveCipher('');
    facts.transport = WsEncryption.effectiveTransport('');
    facts.pem = pem || '';
    facts.rsa = pem === rsaPem;
    out.push({ facts: facts, flags: Metadata.liveFlags() });
  };
  try {
    [false, true].forEach(function (on) {
      [''].concat(settings, questions).forEach(function (turned) {
        run(on, turned, 'sign-then-encrypt', 'aes256-gcm', 'rsa-oaep',
            rsaPem);
      });
    });
    ['aes256-cbc', 'aes256-gcm', 'aes128-gcm', ''].forEach(function (cipher) {
      ['rsa-oaep-mgf1p', 'rsa-oaep', 'rsa-1_5', ''].forEach(function (t) {
        [false, true].forEach(function (on) {
          run(on, '', 'encrypt-then-sign', cipher, t, rsaPem);
        });
      });
    });
    [null, '', 'not a certificate', '-----A-----B-----C----- D\n-----',
     '------BEGIN X-----\r\nAA\tBB\n-----END X------'].forEach(
      function (pem) {
        run(true, '', '', 'aes256-gcm', 'rsa-oaep', pem);
      });
  } finally {
    config.value = realValue;
    questions.forEach(function (name, i) {
      mode[name] = kept[i];
    });
    helpers.ownXmlEncryptionCertificates = keptOwn;
  }
  return out;
}

function mexRequests(WsModel) {
  const MEX = 'http://schemas.xmlsoap.org/ws/2004/09/mex';
  const GET = 'http://schemas.xmlsoap.org/ws/2004/09/transfer/Get';
  const ASK = MEX + '/GetMetadata/Request';
  const OLD = 'http://schemas.xmlsoap.org/ws/2004/08/addressing';
  const TEN = WsModel.term('wsa.namespace', 'addressing');
  const S11 = WsModel.term('soap.namespace', 'soap11');
  const S12 = WsModel.term('soap.namespace', 'soap12');
  const envelope = function (soap, header, body) {
    return '<s:Envelope xmlns:s="' + soap + '" xmlns:a="' + TEN +
      '" xmlns:o="' + OLD + '" xmlns:m="' + MEX + '">' +
      (header === null ? '' : '<s:Header>' + header + '</s:Header>') +
      (body === null ? '' : '<s:Body>' + body + '</s:Body>') +
      '</s:Envelope>';
  };
  const out = [];
  [S11, S12].forEach(function (soap) {
    ['a', 'o'].forEach(function (p) {
      const action = function (value) {
        return '<' + p + ':Action>' + value + '</' + p + ':Action>';
      };
      out.push(envelope(soap, action(GET), ''));
      out.push(envelope(soap, action(' \n' + GET + '\t') + '<' + p +
        ':MessageID>urn:uuid:1&amp;&lt;2&gt;"\'</' + p + ':MessageID>', ''));
      out.push(envelope(soap, action(ASK), '<m:GetMetadata/>'));
      out.push(envelope(soap, action(ASK), ''));
      out.push(envelope(soap, action(ASK), null));
      out.push(envelope(soap, action('urn:another&lt;'), ''));
      out.push(envelope(soap, action(''), ''));
    });
    const ask = function (inner) {
      out.push(envelope(soap, '<a:Action>' + ASK + '</a:Action>',
                        '<m:GetMetadata>' + inner + '</m:GetMetadata>'));
    };
    const CAP = 'urn:iya-sts:metadata:token-capabilities:1';
    ['http://schemas.xmlsoap.org/wsdl/', CAP, ' ' + CAP + '\n', 'urn:none',
     'http://www.w3.org/2001/XMLSchema', ''].forEach(function (dialect) {
      ask('<m:Dialect>' + dialect + '</m:Dialect>');
      ask('<m:Identifier>' + dialect + '</m:Identifier>');
      ask('<m:Dialect>' + dialect + '</m:Dialect><m:Identifier>' + CAP +
          '</m:Identifier>');
    });
    ask('<Dialect>urn:none</Dialect>');
    out.push(envelope(soap, null, ''));
    out.push(envelope(soap, '', ''));
    out.push(envelope(soap, '<Action>' + GET + '</Action>', ''));
    // Both addressing namespaces, the MessageID in the other one.
    out.push(envelope(soap, '<o:Action>' + GET + '</o:Action>' +
      '<a:MessageID>urn:ten</a:MessageID>', ''));
    out.push(envelope(soap, '<o:Action>urn:old</o:Action><a:Action>' + GET +
      '</a:Action><o:MessageID>urn:old</o:MessageID>', ''));
    out.push(envelope(soap, '<a:Action/><o:Action>' + GET + '</o:Action>',
                      ''));
    out.push(envelope(soap, '<a:Action>http://schemas.xmlsoap.org/<!-- c -->' +
      '<![CDATA[ws/2004/09/transfer/Get]]></a:Action>', ''));
    out.push(envelope(soap, '<a:Action>' + GET + '</a:Action>', '')
      .replace('<s:Envelope', '<?xml version="1.0"?>\n<!-- c -->' +
               '<s:Envelope'));
    out.push('<!DOCTYPE x>' + envelope(soap, '<a:Action>' + GET +
                                             '</a:Action>', ''));
    out.push(envelope(soap, '<a:Action>' + GET + '</a:Action>', '')
      .slice(0, -4));
  });
  out.push('', '  \n ', 'not XML', '<a/>', '<Envelope/>',
           '<Envelope xmlns="urn:another"/>',
           '<Other xmlns="' + S11 + '"/>', '<Envelope xmlns="' + S11 + '"/>',
           '<Envelope xmlns="' + S12 + '"><Unclosed></Envelope>');
  // One character past the largest document read, and one at it.
  const large = envelope(S11, '<a:Action>' + GET + '</a:Action>', '');
  [1048576, 1048577].forEach(function (size) {
    out.push(large.replace('</s:Body>', ' '.repeat(size - large.length) +
                           '</s:Body>'));
  });
  return out;
}

function mexVectors(Mex, WsModel) {
  const all = flagsWith(true, { responseSuite: 'iya' });
  const place = PLACES[1];
  const answers = mexRequests(WsModel).map(function (request) {
    return { request: request, flags: flagsWith(false, {}), place: PLACES[0],
             answer: Mex.answer(request, PLACES[0][0], PLACES[0][1],
                                flagsWith(false, {})) };
  });
  mexRequests(WsModel).slice(0, 2).forEach(function (request) {
    answers.push({ request: request, flags: all, place: place,
                   answer: Mex.answer(request, place[0], place[1], all) });
  });
  return answers;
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
  const Metadata = at('ws-trust/wstrust_metadata');
  const XmlModel = at('common/xml_model');
  const model = new XmlModel(['ws.json', 'saml.json'], 'ws');
  return { model: modelVectors(WsModel, tables),
           problems: problemVectors(model, tables),
           capabilities:
             capabilityVectors(at('ws-trust/wstrust_capabilities')),
           metadata: { documents: documentVectors(Metadata),
                       suiteSchema: Metadata.suiteSchema(),
                       live: liveVectors(at, Metadata) },
           mex: mexVectors(at('ws-trust/wstrust_mex'), WsModel) };
}

module.exports = { build: build };
