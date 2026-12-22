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
//                 namespaces, each narrowing, and requests that are not one;
//   messages      wstrust.ts's own: where a credential is read in every
//                 layout of the seats a token can be in, what handleRst()
//                 reads of a request and answers by reading alone, and
//                 every fault, action, reference and issued answer;
//   protection    wstrust-protection-vectors.js: encryption, signatures and
//                 an application's own decryption key.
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

// ---------------------------------------------------------------------------
// ws-trust/wstrust.ts: THE MESSAGES (step 3). An instance built from the
// module's own defaultDeps(), with what decides, signs, mints or stores
// replaced on it, so its PRIVATE methods run as they are and say what they
// found: `credentials.verify` and the kind-specific checks record what they
// were handed instead of deciding on it. handleRst() is driven through its
// public door, and what it asked of each replaced part is the vector.
// ---------------------------------------------------------------------------
const OWNED = ['UsernameToken', 'Assertion', 'BinarySecurityToken'];

function names(WsModel) {
  const KRB = 'http://docs.oasis-open.org/wss/' +
    'oasis-wss-kerberos-token-profile-1.1#';
  return {
    S11: WsModel.term('soap.namespace', 'soap11'),
    S12: WsModel.term('soap.namespace', 'soap12'),
    WSSE: WsModel.term('wsse.namespace', 'secext'),
    WSU: WsModel.term('wsse.namespace', 'utility'),
    WSA: WsModel.term('wsa.namespace', 'addressing'),
    WSP: WsModel.term('wsp.namespace', 'policy'),
    TRUST: WsModel.terms('wst.namespace'),
    JWT: WsModel.term('wst.tokenType', 'jwt'),
    DEL: WsModel.term('saml2.condition', 'delegationNamespace'),
    KRB: ['Kerberosv5_AP_REQ', 'GSS_Kerberosv5_AP_REQ',
          'Kerberosv5_AP_REQ1510', 'GSS_Kerberosv5_AP_REQ1510',
          'Kerberosv5_AP_REQ4120', 'GSS_Kerberosv5_AP_REQ4120']
      .map(function (one) {
        return KRB + one;
      })
  };
}

// The pieces every request below is put together from.
function pieces(n) {
  const S2 = 'urn:oasis:names:tc:SAML:2.0:assertion';
  const S1 = 'urn:oasis:names:tc:SAML:1.0:assertion';
  const bst = function (type, text) {
    return '<wsse:BinarySecurityToken' +
      (type === null ? '' : ' ValueType="' + type + '"') + '>' + text +
      '</wsse:BinarySecurityToken>';
  };
  const p = {
    ut: function (user, pass) {
      return '<wsse:UsernameToken>' +
        (user === null ? '' : '<wsse:Username>' + user + '</wsse:Username>') +
        (pass === null ? '' : '<wsse:Password>' + pass + '</wsse:Password>') +
        '</wsse:UsernameToken>';
    },
    saml2: function (name, id, more) {
      return '<saml:Assertion xmlns:saml="' + S2 + '"' +
        (id === null ? '' : ' ID="' + id + '"') + '>' +
        (name === null ? '' : '<saml:Subject><saml:NameID>' + name +
          '</saml:NameID></saml:Subject>') + (more || '') +
        '</saml:Assertion>';
    },
    saml11: function (name, id, more) {
      return '<a:Assertion xmlns:a="' + S1 + '" AssertionID="' + id +
        '"><a:Subject><a:NameIdentifier>' + name +
        '</a:NameIdentifier></a:Subject>' + (more || '') + '</a:Assertion>';
    },
    audiences: function (list) {
      return '<saml:Conditions xmlns:saml="' + S2 + '">' +
        list.map(function (one) {
          return '<saml:AudienceRestriction><saml:Audience>' + one +
            '</saml:Audience></saml:AudienceRestriction>';
        }).join('') + '</saml:Conditions>';
    },
    delegates: function (list, ns) {
      return '<d:C xmlns:d="' + (ns || n.DEL) + '" xmlns:saml="' + S2 +
        '">' + list.map(function (one) {
        return '<d:Delegate DelegationInstant="' + (one[1] || '') +
          '"><saml:NameID Format="urn:f">' + one[0] +
          '</saml:NameID></d:Delegate>';
      }).join('') + '</d:C>';
    },
    delegates11: function (list, attribute, ns) {
      return '<a:Attribute xmlns:a="' + S1 + '" AttributeName="' +
        (attribute || 'delegates') + '" AttributeNamespace="' +
        (ns || 'urn:iya:sts:delegation') + '">' + list.map(function (one) {
        return '<a:AttributeValue>' + one + '</a:AttributeValue>';
      }).join('') + '</a:Attribute>';
    },
    jwt: function (text) {
      return bst(n.JWT, text);
    },
    krb: function (text, i) {
      return bst(n.KRB[i || 0], text);
    },
    bst: bst,
    keyId: function (text) {
      return '<wsse:SecurityTokenReference><wsse:KeyIdentifier>' + text +
        '</wsse:KeyIdentifier></wsse:SecurityTokenReference>';
    },
    security: function (inner) {
      return '<wsse:Security>' + inner + '</wsse:Security>';
    },
    el: function (name, inner) {
      return '<wst:' + name + '>' + inner + '</wst:' + name + '>';
    },
    applies: function (address) {
      return '<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>' + address +
        '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>';
    }
  };
  p.message = function (header, inner, options) {
    const o = Object.assign({ soap: n.S12, trust: n.TRUST[0], op: 'Issue' },
                            options);
    const type = o.type !== undefined ? o.type : o.trust + '/' + o.op;
    return '<s:Envelope xmlns:s="' + o.soap + '" xmlns:wsse="' + n.WSSE +
      '" xmlns:wsu="' + n.WSU + '" xmlns:wsa="' + n.WSA + '" xmlns:wsp="' +
      n.WSP + '" xmlns:wst="' + o.trust + '"><s:Header>' + header +
      '</s:Header><s:Body><wst:RequestSecurityToken>' +
      (type === null ? '' : p.el('RequestType', type)) + inner +
      '</wst:RequestSecurityToken></s:Body></s:Envelope>';
  };
  return p;
}

// The credentials a request can carry, in each seat, and hostile layouts.
function credentialRequests(n, p) {
  const out = [];
  const add = function (name, xml) {
    out.push({ name: name, xml: xml });
  };
  const kinds = {
    'a UsernameToken': p.ut('alice', ' pass word '),
    'a SAML 2.0 assertion': p.saml2('bob', '_b', p.audiences(['urn:x'])),
    'a SAML 1.1 assertion': p.saml11('carol', '_c'),
    'a JWT': p.jwt(' h.p.s\n'),
    'a Kerberos token': p.krb('AA BB\n\tCC', 1),
    'an unknown token': p.bst('urn:unknown', 'x'),
    'nothing': ''
  };
  const all = Object.keys(kinds);
  const seats = ['OnBehalfOf', 'ActAs', 'RenewTarget', 'ValidateTarget',
                 'CancelTarget'];
  // Every kind in the header beside every kind in every other seat, and
  // the same with no security header at all: a token of another party is
  // never the requester's.
  all.forEach(function (mine) {
    all.forEach(function (theirs) {
      add(mine + ' beside ' + theirs, p.message(p.security(kinds[mine]),
        p.el('OnBehalfOf', kinds[theirs])));
      add(mine + ' and ' + theirs + ' in one header',
          p.message(p.security(kinds[theirs] + kinds[mine]), ''));
    });
    seats.forEach(function (seat) {
      add(mine + ' in ' + seat + ' and no header',
          p.message('', p.el(seat, kinds[mine])));
      add(mine + ' in ' + seat + ' with an empty header',
          p.message(p.security(''), p.el(seat, kinds[mine])));
      add(mine + ' after ' + seat, p.message('', p.el(seat,
        kinds['a SAML 2.0 assertion']) + kinds[mine]));
      add(mine + ' in a Security in ' + seat,
          p.message('', p.el(seat, p.security(kinds[mine]))));
      add(mine + ' deep in ' + seat + ' of a header', p.message(
        p.security('<x><wst:' + seat + '><y>' + kinds[mine] + '</y></wst:' +
                   seat + '></x>'), ''));
    });
    add(mine + ' in a second header', p.message(p.security('') +
      p.security(kinds[mine]), ''));
    add(mine + ' in the first of two headers', p.message(
      p.security(kinds[mine]) + p.security(p.ut('mallory', 'x')), ''));
    add(mine + ' in the Body', p.message('', kinds[mine]));
    add(mine + ' in a Security in the Body', p.message('',
      p.security(kinds[mine])));
    add(mine + ' in a Security of another namespace', p.message(
      '<z:Security xmlns:z="urn:z">' + kinds[mine] + '</z:Security>', ''));
    add(mine + ' beside OnBehalfOf and ActAs', p.message(
      p.security(kinds[mine]), p.el('ActAs', kinds['a SAML 1.1 assertion']) +
      p.el('OnBehalfOf', kinds['a SAML 2.0 assertion'])));
    add(mine + ' in ActAs and the OnBehalfOf empty', p.message('',
      p.el('ActAs', kinds[mine]) + p.el('OnBehalfOf', '')));
    add(mine + ' in OnBehalfOf of no namespace', p.message('',
      '<OnBehalfOf>' + kinds[mine] + '</OnBehalfOf>'));
    add(mine + ' in OnBehalfOf in the wrong case', p.message('',
      '<onbehalfof>' + kinds[mine] + '</onbehalfof>'));
  });
  const header = function (name, inner) {
    add(name, p.message(p.security(inner), ''));
  };
  header('no Username', p.ut(null, 'x'));
  header('no Password', p.ut('alice', null));
  header('an empty Username', p.ut('', 'x'));
  header('a blank Username', p.ut(' \n ', 'x'));
  header('an empty Password', p.ut('alice', ''));
  header('a blank Password', p.ut('alice', '  '));
  header('an incomplete UsernameToken before an assertion',
         p.ut('alice', null) + p.saml2('bob', '_b'));
  header('two UsernameTokens', p.ut('alice', 'a') + p.ut('mallory', 'm'));
  header('a UsernameToken in one', '<wsse:UsernameToken>' +
    p.ut('inner', 'i') + '<wsse:Username>outer</wsse:Username>' +
    '</wsse:UsernameToken>');
  header('two Usernames', '<wsse:UsernameToken><wsse:Username>one' +
    '</wsse:Username><wsse:Username>two</wsse:Username>' +
    '<wsse:Password>x</wsse:Password></wsse:UsernameToken>');
  header('a commented Username', p.ut('al<!-- x -->ice<?pi y?>',
                                      '<![CDATA[<p>&]]>w'));
  header('an escaped Username', p.ut('&lt;a&gt;&amp;&#x41;é\u{1f600}',
                                     '&quot;&#9;p&#13;'));
  // Not U+0085 or U+2028 inside a value: xmldom turns both into a line end,
  // as XML 1.1 has it, and `sts-xml` keeps them, as XML 1.0 does.
  header('odd white space', p.ut('\u00a0\ufeff\u2003x\u3000\u2028',
                                 'p'));
  header('elements in the Username', p.ut('<b>al</b><i>ice</i>', 'p'));
  header('a UsernameToken of no namespace', '<UsernameToken xmlns="">' +
    '<Username>u</Username><Password>p</Password></UsernameToken>');
  header('an assertion with no name', p.saml2(null, '_n'));
  header('an assertion with an empty name', p.saml2('', '_n') );
  header('an assertion with an empty NameID and a NameIdentifier',
         p.saml2('', '_n', '<NameIdentifier>late</NameIdentifier>'));
  header('an assertion with no ID', p.saml2('bob', null));
  header('an assertion with a spaced ID', p.saml2('bob', ' _s '));
  header('an assertion with an empty ID and an AssertionID',
         '<Assertion ID="" AssertionID="_late"/>');
  header('an assertion with a prefixed ID',
         '<Assertion xmlns:q="urn:q" q:ID="_q"/>');
  header('an assertion in an assertion',
         p.saml2(null, '_o', p.saml2('inner', '_i')));
  header('audiences', p.saml2('bob', '_b', p.audiences(
    ['urn:1', ' urn:2 ', '', 'urn:1', 'URN:1'])));
  header('a JWT in the wrong case', p.bst(n.JWT.toUpperCase(), 'x'));
  header('a JWT with a spaced type', p.bst(' ' + n.JWT + ' ', 'x'));
  header('a token of no type', p.bst(null, 'x'));
  header('a Kerberos token with a spaced type',
         p.bst(' ' + n.KRB[2] + '\n', 'AA'));
  header('two JWTs', p.jwt('one') + p.jwt('two'));
  header('an empty JWT', p.jwt(' '));
  header('a Kerberos token before a JWT', p.krb('AA') + p.jwt('j'));
  n.KRB.forEach(function (type, i) {
    header('Kerberos ' + type, p.krb('T' + i, i) + p.krb('AA', 5 - i));
  });
  const seat = function (name, inner) {
    ['OnBehalfOf', 'ActAs'].forEach(function (el) {
      add(name + ' in ' + el, p.message(p.security(p.ut('tier', 'x')),
                                        p.el(el, inner)));
    });
  };
  seat('a reference', p.keyId(' _ref '));
  seat('an assertion with no ID and a reference',
       p.saml2('bob', null) + p.keyId('_ref'));
  seat('an assertion with a blank ID and a reference',
       p.saml2('bob', '  ') + p.keyId('_ref'));
  seat('two assertions', p.saml2('one', '_1', p.audiences(['urn:1'])) +
       p.saml2('two', '_2', p.audiences(['urn:2'])));
  seat('a bare name', '<NameID>typed</NameID>');
  seat('a UsernameToken', p.ut('typed', 'x'));
  seat('text', 'typed');
  seat('delegates', p.saml2('bob', '_b', p.delegates(
    [['one', '2030-01-01T00:00:00Z'], [' two '], ['']])));
  seat('delegates of another namespace', p.saml2('bob', '_b',
    p.delegates([['one']], 'urn:other')));
  seat('SAML 1.1 delegates', p.saml11('bob', '_b',
    p.delegates11(['one', '', ' two ']) + p.delegates11(['three'])));
  seat('SAML 1.1 delegates by another name', p.saml11('bob', '_b',
    p.delegates11(['one'], 'Delegates') +
    p.delegates11(['two'], null, 'urn:other')));
  seat('both kinds of delegates', p.saml2('bob', '_b',
    p.delegates11(['old']) + p.delegates([['new']])));
  seat('a Delegate with no NameID', p.saml2('bob', '_b',
    '<d:Delegate xmlns:d="' + n.DEL + '"/>'));
  add('OnBehalfOf in the header', p.message(p.security('') +
    p.el('OnBehalfOf', p.saml2('header', '_h')),
    p.el('OnBehalfOf', p.saml2('body', '_b'))));
  add('OnBehalfOf in an OnBehalfOf', p.message('', p.el('OnBehalfOf',
    p.el('OnBehalfOf', p.saml2('inner', '_i')))));
  // Bodies and parts that are not where they should be.
  const rst = '<w:RequestSecurityToken xmlns:w="' + n.TRUST[1] + '">' +
    '<w:RequestType>x/Renew</w:RequestType></w:RequestSecurityToken>';
  add('a RequestSecurityToken in the header', p.message(rst, ''));
  add('an AppliesTo in the header', p.message(p.applies('urn:h'),
                                              p.applies('urn:b')));
  add('two Bodies', p.message('', '').replace('</s:Envelope>',
    '<s:Body>' + rst + '</s:Body></s:Envelope>'));
  add('a Body of another namespace first', p.message('', '').replace(
    '<s:Header>', '<Body>' + rst + '</Body><s:Header>'));
  add('a Body inside the header', p.message('<s:Body>' + rst + '</s:Body>',
                                            ''));
  add('a wrapped Body', p.message('', '').replace('<s:Body>',
    '<w><s:Body>').replace('</s:Body>', '</s:Body></w>'));
  add('an Envelope in an Envelope', '<e>' + p.message('', '') + '</e>');
  add('no Envelope', '<RequestSecurityToken/>');
  add('a Lifetime outside', p.message('<x><Lifetime/><Delegatable/>' +
    '<Forwardable/><KeyType/></x>', ''));
  // As deep as a hostile request would nest one.
  add('deep', p.message(p.security('<a>'.repeat(2000) + p.ut('deep', 'd') +
                                   '</a>'.repeat(2000)), ''));
  return out;
}

function rstRequests(n, p) {
  const out = [];
  const add = function (name, xml, contentType, connection) {
    out.push({ name: name, xml: xml, contentType: contentType || '',
               kerberos: connection || {} });
  };
  const ops = ['Issue', 'Renew', 'Validate', 'Cancel'];
  [n.S11, n.S12].forEach(function (soap) {
    n.TRUST.concat(['urn:another']).forEach(function (trust) {
      ops.forEach(function (op) {
        const o = { soap: soap, trust: trust, op: op };
        const target = op === 'Issue' ? '' : p.el(op + 'Target',
          p.saml2('held', '_h'));
        add(op + ' ' + trust, p.message('', target + p.applies('urn:rp?a&amp;' +
          'b=&lt;c&gt;'), o));
        add(op + ' of a ticket', p.message('', p.el(op + 'Target',
          p.krb('A A')), o));
        add(op + ' of an accepted ticket', p.message('', p.el(op + 'Target',
          p.krb('A A')), o), '', { AA: { ok: true } });
        add(op + ' of a refused ticket', p.message('', p.el(op + 'Target',
          p.krb('A A')), o), '', { AA: { ok: false, reason: 'its <why>' } });
        add(op + ' for two', p.message('', target +
          p.el('OnBehalfOf', p.saml2('one', '_1')) +
          p.el('ActAs', p.saml2('two', '_2')), o));
      });
    });
  });
  ['', 'Issue', 'x/Issue/', '/ISSUE', 'x/ rEnEw ', 'x/Validate?', 'cancel',
   'x/KET', '\u0130ssue', null].forEach(function (type) {
    add('RequestType ' + type, p.message('', '', { type: type }));
  });
  const one = function (name, inner, options) {
    add(name, p.message('', inner, options));
  };
  ['', ' ', 'empty'].forEach(function (target) {
    one('Validate ' + target, target === 'empty' ? ''
      : p.el('ValidateTarget', target), { op: 'Validate' });
  });
  one('Validate text', p.el('ValidateTarget', 'x'), { op: 'Validate' });
  one('Validate an empty token', p.el('ValidateTarget',
    '<BinarySecurityToken/>'), { op: 'Validate' });
  one('Validate another element', p.el('ValidateTarget', '<x/>'),
      { op: 'Validate' });
  one('Renew a name', p.el('RenewTarget', p.saml11(' held ', '_h')),
      { op: 'Renew' });
  one('Renew nobody', p.el('RenewTarget', p.saml2('', '_h')),
      { op: 'Renew' });
  const SAML = 'http://docs.oasis-open.org/wss/' +
    'oasis-wss-saml-token-profile-1.1#SAMLV';
  [n.JWT, ' ' + n.JWT + ' ', SAML + '1.1', SAML + '2.0', 'jwt', 'saml11',
   'urn:oasis:names:tc:SAML:1.0:assertion', 'urn:unknown', '',
   n.JWT.toUpperCase()].forEach(function (type) {
    one('TokenType ' + type, p.el('TokenType', type));
  });
  one('AppliesTo text', '<wsp:AppliesTo> urn:text </wsp:AppliesTo>');
  one('AppliesTo empty', '<wsp:AppliesTo/>');
  one('AppliesTo an empty address', p.applies('') );
  one('AppliesTo an empty address and text', '<wsp:AppliesTo>t<Address/>' +
      '</wsp:AppliesTo>');
  one('AppliesTo twice', p.applies('urn:1') + p.applies('urn:2'));
  one('AppliesTo in no namespace', '<AppliesTo><Address>urn:n</Address>' +
      '</AppliesTo>');
  const life = function (from, to) {
    one('Lifetime ' + from + ' to ' + to, p.el('Lifetime',
      (from === null ? '' : '<wsu:Created>' + from + '</wsu:Created>') +
      (to === null ? '' : '<wsu:Expires>' + to + '</wsu:Expires>')));
  };
  const T = '2030-01-01T00:00:00Z';
  ['2030-01-01T00:30:00Z', '2030-01-01T00:00:01Z', '2030-01-01T00:00:29.9Z',
   '2030-01-01T00:01:30Z', '2030-01-01T00:01:29.999Z',
   '2030-01-01T00:01:30.4999999Z', '2030-01-01T24:00:00Z',
   '2030-01-01T24:00:01Z', '2030-01-02T00:00:00.001Z', '2031-01-01T00:00Z',
   '2030-01-01T02:00:00+01:30', '2030-01-01T00:00:00-23:59', '2030-01-02',
   '2030-02', '2031', '2030-02-31T00:00:00Z', '2030-02-32T00:00:00Z',
   '2030-13-01T00:00:00Z', '2030-01-01T00:60:00Z', '2030-01-01T01:00:60Z',
   '2030-01-01T01:00:00', '2030-01-01T01:00:00.Z', '+002030-01-01T01:00:00Z',
   '-002030-01-01T01:00:00Z', '-000000-01-01T00:00:00Z',
   '+275760-09-13T00:00:00Z', '+275760-09-13T00:00:00.001Z', T,
   '2029-12-31T23:59:59Z', '2030-01-01T01Z', 'tomorrow', ' ', null]
    .forEach(function (to) {
      life(T, to);
    });
  life(null, T);
  life('', T);
  life('\n ' + T + ' ', ' 2030-01-01T01:00:00Z\n');
  life('1969-12-31T23:59:00Z', '1970-01-01T00:01:00Z');
  life('-000001-12-31T00:00:00Z', '0000-01-01T00:00:00Z');
  ['text/xml', 'TEXT/XML; charset=utf-8', 'application/soap+xml', ''].forEach(
    function (type) {
      ['', ' \n', 'not XML', '<a><b></a>', '<!DOCTYPE a><a/>', '<a/>',
       '<a xmlns:s="' + n.S11 + '"/>', '<x xmlns="' + n.S11 + '"/>',
       p.message('', '').slice(0, -3),
       '<b/>' + p.message('', ''), 'text' + p.message('', ''),
       p.message('', '') + '<b/>'].forEach(function (body) {
        add('a body with ' + type, body, type);
      });
    });
  const large = p.message('', p.applies('urn:large'));
  [1048576, 1048577].forEach(function (size) {
    add('large', large.replace('</s:Body>', ' '.repeat(size - large.length) +
                               '</s:Body>'));
  });
  return out;
}

function messageVectors(at, WsModel) {
  const { WsTrust } = at('ws-trust/wstrust');
  const mode = at('common/mode');
  const validation = at('common/validation');
  const krb5Tokens = at('kerberos/krb5_tokens');
  const n = names(WsModel);
  const p = pieces(n);
  const real = WsTrust.defaultDeps();
  let seen = null;
  const instance = function (verifies) {
    const w = new WsTrust(Object.assign({}, real, {
      mode: Object.assign({}, mode, {
        verifiesCredentials: function () {
          return verifies;
        } }),
      credentials: Object.assign({}, real.credentials, {
        verify: function (user, pass) {
          seen.push({ kind: 'password', user: user, pass: pass });
          return { ok: true };
        } }),
      gate: Object.assign({}, real.gate, {
        ISSUANCE: real.gate.ISSUANCE,
        check: function (question) {
          seen.push({ kind: 'gate', subject: question.subject.name });
          return { allowed: true };
        } }),
      delegationPolicy: Object.assign({}, real.delegationPolicy, {
        decide: function () {
          return { allowed: true, semantics: 'impersonation' };
        } }),
      hasSubjectResolver: function () {
        return false;
      },
      applications: { get: function () {
        return null;
      }, forClientId: function () {
        return null;
      }, forAppliesTo: function () {
        return null;
      }, seen: function () {
        return null;
      } }
    }));
    w.applicationCredentialFor = function () {
      return null;
    };
    w.appliesToApplication = function () {
      return null;
    };
    return w;
  };
  const indexer = function (doc) {
    const all = doc.getElementsByTagNameNS('*', '*');
    const list = [];
    for (let i = 0; i < all.length; i++) {
      list.push(all[i]);
    }
    return function (el) {
      return el ? list.indexOf(el) : -1;
    };
  };
  const parse = function (xml) {
    const read = validation.parseXml(xml, 'request');
    if (!read.ok) {
      throw new Error('a credential request is not XML: ' + read.detail +
                      ' ' + xml.slice(0, 400));
    }
    return read.value;
  };

  // --- where a credential is read ------------------------------------------
  const claims = credentialRequests(n, p).map(function (one) {
    const doc = parse(one.xml);
    const at_ = indexer(doc);
    const w = instance(true);
    const dev = instance(false);
    const read = function (kind, el, extra) {
      seen.push(Object.assign({ kind: kind, element: at_(el) }, extra));
      return { ok: false, reason: kind, errorCode: 'recorded' };
    };
    [w, dev].forEach(function (i) {
      i.readOwnJwt = function (text) {
        return read('jwt', null, { text: text });
      };
      i.kerberosCredential = function (el) {
        return read('kerberos', el, { text: i.kerberosTextOf(el),
          type: String(el.getAttribute('ValueType') || '') });
      };
      i.delegatedKerberos = function (el, element) {
        read('kerberos', el, { text: i.kerberosTextOf(el), via: element });
        return { refused: 'kerberos' };
      };
    });
    w.checkedAssertion = function (el) {
      return read('assertion', el);
    };
    const run = function (work) {
      seen = [];
      const answer = work();
      return { seen: seen, answer: answer };
    };
    const kerberos = w.kerberosElementsIn(doc);
    const scope = w.credentialScope(doc);
    const named = function (ref) {
      seen = [];
      w.kerberosSignature(doc, '', { keyReference: ref }, null,
        function (code) {
          seen.push({ kind: code });
          return { ok: false };
        });
      return seen[0].kind === 'kerberos' ? seen[0].element : -1;
    };
    const texts = kerberos.map(function (el) {
      return w.kerberosTextOf(el);
    }).concat(['', 'absent']);
    const outside = w.partsOutsideSignedBody(doc);
    return {
      name: one.name, xml: one.xml, scope: at_(scope),
      owned: OWNED.map(function (name) {
        return { name: name, whole: at_(w.firstOwnedByRequester(doc, name)),
                 scope: at_(w.firstOwnedByRequester(scope, name)) };
      }),
      product: run(function () {
        return w.messageCredential(doc);
      }),
      development: run(function () {
        return dev.messageCredential(doc);
      }),
      delegatedProduct: run(function () {
        return w.delegatedSubject(doc);
      }),
      delegated: run(function () {
        return dev.delegatedSubject(doc);
      }),
      jwt: at_(w.requesterJwtElement(scope)),
      ticket: at_(w.requesterKerberosElement(scope)),
      kerberos: kerberos.map(function (el) {
        return { element: at_(el), text: w.kerberosTextOf(el),
                 type: el.getAttribute('ValueType'),
                 another: w.insideAnotherPartysToken(el) };
      }),
      references: texts.map(function (text) {
        const id = krb5Tokens.keyIdentifierOf(Buffer.from(text, 'base64'));
        return { text: text, id: id,
                 token: named({ kind: 'kerberos', tokenB64: text }),
                 byId: named({ kind: 'kerberos-id', keyIdentifier: id }) };
      }),
      signedBody: at_(w.signedBodyOf(doc)), outside: outside,
      trustNs: w.trustNsOf(doc)
    };
  });

  // --- handleRst(), through its public door --------------------------------
  const config = Object.assign({}, real.config);
  const limits = [[60, 1440], [2000, 30]];
  const requests = [];
  rstRequests(n, p).forEach(function (one) {
    // The large ones and most others once; every Lifetime under both.
    (/^Lifetime/.test(one.name) ? limits : [limits[0]]).forEach(
      function (limit) {
        const w = instance(false);
        w.deps.config = Object.assign(config, { value: function (key) {
          return key === 'wstrust.tokenLifetimeMin' ? limit[0]
            : key === 'wstrust.maxTokenLifetimeMin' ? limit[1]
              : real.config.value(key);
        } });
        const asked = {};
        w.unregisteredApplication = function (op, audience, stated) {
          Object.assign(asked, { op: op, audience: audience,
                                 stated: stated });
          return null;
        };
        w.sealedBody = function (xml) {
          return { xml: xml };
        };
        w.recordDelegatedSubject = function () {
          return undefined;
        };
        w.issueKerberos = function () {
          throw new Error('no Kerberos TokenType is in these requests');
        };
        w.buildToken = function (type, subject, audience, lifetime) {
          Object.assign(asked, { tokenType: type, subject: subject,
                                 lifetime: lifetime });
          return { xml: '<t/>', tokenType: type, ref: '', id: 'i',
                   created: 'C', expires: 'E' };
        };
        w.issueSealed = function (issuing, tok, signIn, held) {
          return { status: 200, version: issuing.version, body: held.xml };
        };
        seen = [];
        const answer = w.handleRst(one.xml, one.contentType,
          { connection: { kerberos: one.kerberos } });
        requests.push({ name: one.name, xml: one.xml, limit: limit,
          contentType: one.contentType, kerberos: one.kerberos,
          asked: asked, status: answer.status, version: answer.version,
          errorCode: answer.errorCode || '', body: answer.body });
      });
  });

  // --- what the writers write ----------------------------------------------
  const w = instance(false);
  const REASONS = ['', 'a <b> & "c" \'d\' é'];
  const FAULTS = ['InvalidRequest', 'FailedAuthentication', 'RequestFailed',
    'AuthenticationBadElements', 'BadRequest', 'ExpiredData', 'InvalidScope',
    'FailedCheck', ''];
  const faults = [];
  const receivers = [];
  const tokens = [];
  const keptHides = mode.hidesFailureDetail;
  ['1.1', '1.2'].forEach(function (version) {
    FAULTS.forEach(function (fault) {
      n.TRUST.concat(['', 'urn:"<&>']).forEach(function (ns) {
        REASONS.forEach(function (reason) {
          faults.push({ version: version, fault: fault, ns: ns,
            reason: reason, body: w.soapFault(version, reason, fault, ns) });
        });
      });
    });
    [false, true].forEach(function (hides) {
      REASONS.concat(['x'.repeat(50)]).forEach(function (why) {
        const res = { sent: {}, status: function (s) {
          this.sent.status = s;
          return this;
        }, type: function (t) {
          this.sent.type = t;
          return this;
        }, send: function (b) {
          this.sent.body = b;
          return this;
        }, setHeader: function () {
          return undefined;
        }, locals: {} };
        mode.hidesFailureDetail = function () {
          return hides;
        };
        try {
          w.stsEndpointNow({ headers: { 'content-type': version === '1.1'
            ? 'text/xml' : 'application/soap+xml' } }, res, null,
                           { error: { message: why || 'e' } });
        } finally {
          mode.hidesFailureDetail = keptHides;
        }
        receivers.push(Object.assign({ version: version, hides: hides,
                                       why: why || 'e' }, res.sent));
      });
    });
    // finishIssue() over each kind of token, version and operation.
    n.TRUST.forEach(function (ns) {
      ['issue', 'renew', 'other'].forEach(function (op) {
        ['', 'urn:rp&<"\'>'].forEach(function (audience) {
          ['saml2', 'saml11', 'jwt', 'kerberos'].forEach(function (kind) {
            const id = '_i&<"\'>';
            const krb = w.tokenReference(krb5Tokens.KEY_IDENTIFIER,
                                         krb5Tokens.BASE64_ENCODING, id);
            // The two assertions' own functions read the identifier out of
            // the assertion's text, so theirs is one that needs no escape.
            const tok = kind === 'saml2'
              ? w.saml2TokenFrom('<A Version="2.0" ID="_id-2"/>')
              : kind === 'saml11'
                ? w.saml11TokenFrom('<A AssertionID="_id-1"/>')
                : kind === 'jwt' ? w.jwtTokenFrom({ token: 'h.p.s', jti: 'j' })
                  : { xml: '<k/>', tokenType: n.KRB[1], id: id,
                      ref: w.requestedReference('attached', krb),
                      unattached: w.requestedReference('unattached', krb),
                      proof: '<wst:RequestedProofToken/>' };
            Object.assign(tok, { created: '2030-01-01T00:00:00.000Z',
                                 expires: '2030-01-01T01:00:00.000Z' });
            w.sealedBody = function (xml) {
              return { xml: xml };
            };
            w.issueSealed = function (issuing, token, signIn, held) {
              return held.xml;
            };
            tokens.push({ version: version, ns: ns, op: op, kind: kind,
              audience: audience, id: tok.id, xml: tok.xml,
              tokenType: tok.tokenType, proof: tok.proof || '',
              created: tok.created, expires: tok.expires,
              body: w.finishIssue({ doc: null, version: version, trustNs: ns,
                audience: audience, auth: {}, lifetimeMin: 60, op: op,
                keyTypeIssued: WsModel.relative('wst.keyType', 'bearer',
                                                ns) }, tok) });
          });
        });
      });
    });
  });
  const actions = [];
  n.TRUST.concat(['urn:another']).forEach(function (ns) {
    ['issue', 'renew', 'validate', 'cancel'].forEach(function (op) {
      actions.push({ ns: ns, op: op, pre: WsTrust.preOasis(ns),
                     action: WsTrust.answerAction(op, ns) });
    });
  });
  return { claims: claims, requests: requests, faults: faults,
           receivers: receivers, tokens: tokens, actions: actions };
}

async function build(ROOT) {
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
           mex: mexVectors(at('ws-trust/wstrust_mex'), WsModel),
           messages: messageVectors(at, WsModel),
           protection: await require('./wstrust-protection-vectors.js')
             .build(at),
           credentials: await require('./wstrust-credential-vectors.js')
             .build(at),
           operations: await require('./wstrust-operation-vectors.js')
             .build(at) };
}

module.exports = { build: build, names: names, pieces: pieces };
