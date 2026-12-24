// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/token-samples-page.js
//
// ===========================================================================
// WRITES THE SAMPLES INTO docs/v1.2.x/token-samples.md (#3229) from what
// capture-token-samples.js and
// capture-token-certificates.sh captured.
//
//   node tests/tools/token-samples-page.js page.md captures
//
// `captures` holds jose-<family>.json, and certs-<family>/ with OpenSSL's
// text of each certificate, CRL and OCSP response and its size in
// sizes.json, for the families classical, hybrid and postQuantum.
//
// The prose is the page's own and is left alone. Under each heading named in
// SECTIONS, the encoded token, its header and its payload are replaced by
// the classical capture's, and the hybrid and post-quantum ones follow
// between two `algorithms` comments, which a later run replaces.
//
// Only the page is written. A heading that is not there, or one with no
// header or payload block to replace, stops the run with nothing written.
// ===========================================================================

const fs = require('fs');
const log = require('bunyan').createLogger({ name: 'token-samples-page',
  level: process.env.LOG_LEVEL || 'info' });

const FAMILIES = ['classical', 'hybrid', 'postQuantum'];
const TITLES = { classical: 'Classical', hybrid: 'Hybrid',
                 postQuantum: 'Post-quantum' };
// Heading, the capture's name for it, and whether the token is given whole.
const SECTIONS = [
  ['## OAuth 2.0 access token', 'accessToken', true],
  ['## OpenID Connect ID Token', 'idToken', true],
  ['### Introspection response as a JWT (RFC 9701)', 'introspection'],
  ['### UserInfo response as a JWT', 'userinfo'],
  ['### Back-channel Logout Token', 'logoutToken'],
  ['### Software statement (RFC 7591 section 2.3)', 'softwareStatement'],
  ['### Signed discovery metadata (`signed_metadata`)', 'signedMetadata'],
  ['### SD-JWT VC (`dc+sd-jwt`)', 'sdJwtVc'],
  ['### W3C VC as a JWT (`jwt_vc_json`)', 'jwtVcJson'],
  ['### Token Status List (`statuslist+jwt`)', 'tokenStatusList'],
  ['### Bitstring Status List credential (`vc+jwt`)', 'bitstringStatusList'],
  ['### OpenID4VP request object (`oauth-authz-req+jwt`)', 'requestObject'],
  ['### Domain Linkage Credential', 'domainLinkage'],
  ['### `jwt-signed`', 'gnap:jwt-signed']
];

// The page's own event headings, and the type each is.
const EVENTS = {
  'Verification': 'ssf/event-type/verification',
  'session-established': 'caep/event-type/session-established',
  'session-presented': 'caep/event-type/session-presented',
  'session-revoked': 'caep/event-type/session-revoked',
  'credential-change': 'caep/event-type/credential-change',
  'assurance-level-change': 'caep/event-type/assurance-level-change',
  'token-claims-change': 'caep/event-type/token-claims-change',
  'device-compliance-change': 'caep/event-type/device-compliance-change',
  'risk-level-change': 'caep/event-type/risk-level-change',
  'account-disabled': 'risc/event-type/account-disabled',
  'account-enabled': 'risc/event-type/account-enabled',
  'credential-compromise': 'risc/event-type/credential-compromise',
  'account-credential-change-required':
    'risc/event-type/account-credential-change-required',
  'identifier-changed': 'risc/event-type/identifier-changed'
};
// Heading, the capture's name, and what the document's block starts with.
const XML = [
  ['## SAML 2.0 assertion', 'saml2Response', '<samlp:Response'],
  ['### SAML 2.0 identity provider metadata', 'saml2Metadata',
   '<md:EntityDescriptor'],
  ['## SAML 1.1 assertion', 'saml11Response', '<samlp:Response'],
  ['### WS-Federation sign-in response', 'wsfedResponse',
   '<t:RequestSecurityTokenResponse'],
  ['### WS-Trust RSTR carrying a SAML 2.0 assertion', 'wstrustSaml2',
   '<soap:Envelope']
];
// Heading, the captured file, and what its block starts with.
const CERTIFICATES = [
  ['### Root CA', 'root', 'Certificate:'],
  ['### JOSE signing certificate (the key behind every JWT above)',
   'jose-leaf', 'Certificate:'],
  ['### TLS server certificate', 'tls', 'Certificate:'],
  ['### A certificate issued over EST', 'est', 'Certificate:'],
  ['### A certificate issued over ACME', 'acme', 'Certificate:'],
  ['### A certificate issued over SCEP', 'scep', 'Certificate:'],
  ['### X509-SVID (`FetchX509SVID`)', 'svid', 'Certificate:'],
  ['### CRL', 'crl', 'Certificate Revocation List'],
  ['### OCSP response', 'ocsp', 'OCSP Response Data']
];

/**
 * Cuts the long values of a decoded sample, as the page says it does.
 *
 * @param {any} value - the value
 * @returns {any} the value, cut
 */
function cut(value) {
  log.debug("Entering cut().");
  let out = value;
  if (Array.isArray(value)) {
    // A long list of names (the algorithm lists) keeps its first four.
    const long = value.length > 8 && value.every(function (one) {
      return typeof one === 'string';
    });
    out = (long ? value.slice(0, 4) : value).map(function (one) {
      return cut(one);
    }).concat(long ? ['…'] : []);
  } else if (value && typeof value === 'object') {
    out = {};
    Object.keys(value).forEach(function (key) {
      out[key] = cut(value[key]);
    });
  } else if (typeof value === 'string' && value.length > 160 &&
             !/\s/.test(value) && !/^https?:/.test(value)) {
    out = value.slice(0, 40) + '…';
  }
  log.debug("Leaving cut().");
  return out;
}

/**
 * An encoded token, whole or shortened.
 *
 * @param {string} token - the token
 * @param {boolean} [whole] - give it whole
 * @returns {string} the text
 */
function encoded(token, whole) {
  log.debug("Entering encoded().");
  log.debug("Leaving encoded().");
  return whole ? token : token.slice(0, 60) + '…' + token.slice(-20);
}

/**
 * A JSON block.
 *
 * @param {any} value - what it holds
 * @returns {string} the fenced block
 */
function json(value) {
  log.debug("Entering json().");
  log.debug("Leaving json().");
  return '```json\n' + JSON.stringify(cut(value), null, 2) + '\n```';
}

/**
 * The hybrid and post-quantum half of a section.
 *
 * @param {object} by - the samples by family
 * @param {boolean} [whole] - give the tokens whole
 * @returns {string} the markdown
 */
function algorithms(by, whole) {
  log.debug("Entering algorithms().");
  const lines = ['<!-- algorithms -->', '',
    '**The same token in three algorithms:**', '',
    '| | `alg` | Signature | Whole token |', '|---|---|---|---|'];
  FAMILIES.forEach(function (family) {
    const one = by[family];
    lines.push('| ' + TITLES[family] + ' | `' + one.header.alg + '` | ' +
      one.signatureBytes.toLocaleString('en-US') + ' bytes | ' +
      one.length.toLocaleString('en-US') + ' characters |');
  });
  ['hybrid', 'postQuantum'].forEach(function (family) {
    const one = by[family];
    lines.push('', '*' + TITLES[family] + ', encoded' +
      (whole ? '' : ' (shortened)') + ':*', '');
    if (whole) {
      lines.push('<details markdown="1"><summary>' +
        one.length.toLocaleString('en-US') + ' characters</summary>', '');
    }
    lines.push('```text', encoded(one.encoded, whole), '```');
    if (whole) {
      lines.push('', '</details>');
    }
    lines.push('', '*Header:*', '', json(one.header));
  });
  lines.push('', '<!-- /algorithms -->');
  log.debug("Leaving algorithms().");
  return lines.join('\n');
}

/**
 * One section with its samples replaced.
 *
 * @param {string} text - the section, its heading first
 * @param {object} by - the samples by family
 * @param {boolean} [whole] - give the tokens whole
 * @returns {string} the section
 */
function section(text, by, whole) {
  log.debug("Entering section().");
  const now = by.classical;
  const few = /\*Payload \(\d+ members/.test(text);
  let out = text.replace(/\n*<!-- algorithms -->[\s\S]*?<!-- \/algorithms -->/,
                         '');
  const seen = { token: false, header: false, payload: false };
  let last = 0;
  out = out.replace(/```(text|json)\n([\s\S]*?)\n```/g,
                    function (all, kind, body, at) {
    let made = '';
    if (kind === 'text' && !seen.token && /^eyJ/.test(body)) {
      seen.token = true;
      made = '```text\n' + encoded(now.encoded, whole) + '\n```';
    } else if (kind === 'json' && !seen.header && /"alg":/.test(body)) {
      seen.header = true;
      made = json(now.header);
    } else if (kind === 'json' && seen.header && !seen.payload) {
      seen.payload = true;
      made = json(few ? members(now.payload, body) : now.payload);
    }
    if (made) {
      last = at + all.length;
    }
    return made || all;
  });
  if (!seen.header || !seen.payload || !last) {
    log.debug("Leaving section(). Nothing to replace.");
    throw new Error('no header and payload under ' + text.split('\n')[0]);
  }
  log.debug("Leaving section().");
  out = out.replace(/\*Payload \(\d+ members/, '*Payload (' +
                    Object.keys(now.payload).length + ' members');
  return out.replace(/\n*$/, '\n\n') + algorithms(by, whole) + '\n\n';
}

/**
 * The members of a document that the page already shows of it.
 *
 * @param {object} value - the document
 * @param {string} shown - the block on the page
 * @returns {object} those members, in the page's order
 */
function members(value, shown) {
  log.debug("Entering members().");
  const out = {};
  (shown.match(/^ {2}"[^"]+"(?=:)/gm) || []).forEach(function (line) {
    const name = line.trim().slice(1, -1);
    if (value[name] !== undefined) {
      out[name] = value[name];
    }
  });
  log.debug("Leaving members().");
  return out;
}

/**
 * Replaces a section's fenced blocks one by one.
 *
 * @param {string} text - the section
 * @param {Array<string|null>} blocks - each block's new body, or null to
 *   leave it
 * @returns {string} the section
 */
function blocksOf(text, blocks) {
  log.debug("Entering blocksOf().");
  let i = -1;
  const out = text.replace(/```(\w+)\n[\s\S]*?\n```/g, function (all, kind) {
    i += 1;
    return typeof blocks[i] === 'string'
      ? '```' + kind + '\n' + blocks[i] + '\n```' : all;
  });
  if (i + 1 < blocks.length) {
    throw new Error('too few blocks under ' + text.split('\n')[0]);
  }
  log.debug("Leaving blocksOf().");
  return out;
}

/**
 * The sections with one algorithm to show, or none.
 *
 * @param {object} c - the classical captures
 * @param {object} enrolled - what capture-token-enrollments.js kept
 * @returns {Array<any>} rows of heading and blocks
 */
function singles(c, enrolled) {
  log.debug("Entering singles().");
  const text = function (value) {
    return JSON.stringify(cut(value), null, 2);
  };
  const part = function (token, i) {
    return JSON.parse(Buffer.from(token.split('.')[i], 'base64url')
      .toString('utf8'));
  };
  const c1 = function (kind) {
    return c[kind].classical;
  };
  const svid = enrolled.jwtsvid.svids[0].svid;
  const token = enrolled.offer.token.access_token;
  const offered = enrolled.offer.offer;
  const uri = offered.byValue.offerUri;
  const exchanged = c1('tokenExchange');
  const grant = JSON.parse(JSON.stringify(c1('gnap:jwt-encrypted').response));
  grant.access_token.value = encoded(grant.access_token.value);
  const meta = c1('cryptoMetadata').payload;
  const zcap = JSON.parse(Buffer.from(c1('gnap:zcap').encoded, 'base64url')
    .toString('utf8'));
  const scep = {};
  ['id', 'challenge', 'profile', 'expiresAt', 'target', 'entryUri', 'url']
    .forEach(function (name) {
      scep[name] = enrolled.scep[name];
    });
  log.debug("Leaving singles().");
  return [
    ['### Refresh token', [null, encoded(c1('refreshToken').encoded),
                           text(c1('refreshToken').header)]],
    ['### Token exchange (RFC 8693)', [null, text({
      access_token: encoded(exchanged.encoded), token_type: 'Bearer',
      expires_in: 3600, issued_token_type:
        'urn:ietf:params:oauth:token-type:access_token' }),
      text(exchanged.payload)]],
    ['### WS-Trust JWT', [encoded(c1('wstrustJwt').encoded),
                          text(c1('wstrustJwt').header),
                          text(c1('wstrustJwt').payload)]],
    ['### W3C VC with a Data Integrity proof (`ldp_vc`)',
     [text(c1('ldpVc').json)]],
    ['### Crypto metadata (`/crypto/metadata.jwt`)', [
      text(c1('cryptoMetadata').header),
      text(Object.assign({}, meta, { units: meta.units.slice(0, 1) }))]],
    ['### Credential Offer and the pre-authorized code grant', [
      uri.slice(0, 90) + '…' + uri.slice(-20), text(offered.credentialOffer),
      'curl -X POST ' + new URL(offered.credentialOffer.credential_issuer)
        .origin + '/oauth2/token \\\n  -d grant_type=' +
        Object.keys(offered.credentialOffer.grants)[0] +
        ' \\\n  -d pre-authorized_code=' + Object.values(
        offered.credentialOffer.grants)[0]['pre-authorized_code'] +
        ' \\\n  -d tx_code=' + offered.txCode, text(part(token, 1))]],
    ['## GNAP access tokens', [null, text(grant)]],
    ['### `jwt-encrypted`', [encoded(c1('gnap:jwt-encrypted').encoded),
                             text(part(c1('gnap:jwt-encrypted').encoded, 0))]],
    ['### `zcap`', [text(zcap)]],
    ['### JWT-SVID (`FetchJWTSVID`, audience `https://api.example.org`)',
     [encoded(svid), text(part(svid, 0)), text(part(svid, 1))]],
    ['### A certificate issued over ACME', [text(enrolled.acme)]],
    ['### A certificate issued over SCEP', [text(scep)]]
  ];
}

/**
 * XML indented for reading, with its long values cut.
 *
 * @param {string} xml - the document as sent
 * @returns {string} the document as shown
 */
function pretty(xml) {
  log.debug("Entering pretty().");
  const out = [];
  let depth = 0;
  // Certificates past the first repeat the chain the page describes.
  const shown = xml.replace(/<\?xml[^>]*\?>\s*/, '').replace(
    /(<ds:X509Certificate>[^<]*<\/ds:X509Certificate>)(\s*<ds:X509Certificate>[^<]*<\/ds:X509Certificate>)+/g,
    '$1<!-- and the rest of its chain -->');
  const tokens = shown.match(/<!--[\s\S]*?-->|<[^>]+>|[^<]+/g) || [];
  for (let i = 0; i < tokens.length; i += 1) {
    const one = tokens[i];
    const pad = function () {
      return '  '.repeat(Math.max(depth, 0));
    };
    if (!one.trim()) {
      continue;
    }
    if (/^<\//.test(one)) {
      depth -= 1;
      out.push(pad() + one);
    } else if (/^<!--/.test(one) || /\/>$/.test(one)) {
      out.push(pad() + one);
    } else if (/^</.test(one)) {
      const text = tokens[i + 1] || '';
      if (/^[^<]/.test(text) && /^<\//.test(tokens[i + 2] || '')) {
        const flat = text.replace(/\s+/g, '');
        out.push(pad() + one + (flat.length > 100 && !/^https?:/.test(flat)
          ? flat.slice(0, 24) + '…' : text.trim()) + tokens[i + 2]);
        i += 2;
      } else {
        out.push(pad() + one);
        depth += 1;
      }
    } else {
      out.push(pad() + one.trim());
    }
  }
  log.debug("Leaving pretty().");
  return out.join('\n');
}

/**
 * OpenSSL's text with its hex dumps cut.
 *
 * @param {string} text - the text
 * @returns {string} the text as shown
 */
function dump(text) {
  log.debug("Entering dump().");
  const out = [];
  let skipping = false;
  let serial = false;
  text.replace(/-----BEGIN[\s\S]*$/, '').replace(
    /(OCSP Response Data[\s\S]*?)\nCertificate:[\s\S]*$/, '$1')
    .split('\n').forEach(function (line) {
    if (serial) {
      out.push(line.trimEnd());
      serial = false;
      return;
    }
    serial = /Serial Number:\s*$/.test(line);
    const printable = /^[\x20-\x7e\t]*$/.test(line);
    const heading = /^\s*(X509v3 |Authority Information|Signature Algorithm|Subject|Certificate:|\S+ Alternative)/
      .test(line);
    if (/X509v3 (Subject Alternative Public Key Info|Alternative Signature (Algorithm|Value))/
      .test(line)) {
      // OpenSSL has no reader for these three and prints raw bytes.
      out.push(line.trimEnd(), ' '.repeat(16) + '…');
      skipping = true;
      return;
    }
    if (skipping && !heading) {
      return;
    }
    skipping = false;
    if (/^\s*([0-9a-fA-F]{2}:){9,}[0-9a-fA-F]{0,2}\s*$/.test(line) &&
        !/^\s*([0-9A-F]{2}:){19}[0-9A-F]{2}\s*$/.test(line) ||
        /^\s*([0-9a-f]{2}:){1,14}[0-9a-f]{0,2}\s*$/.test(line) &&
        /…$/.test(out[out.length - 1] || '') || !printable) {
      if (!/…$/.test(out[out.length - 1] || '')) {
        out.push(/^\s*/.exec(line)[0] + '…');
      }
      return;
    }
    out.push(line.trimEnd());
  });
  log.debug("Leaving dump().");
  return out.join('\n').replace(/\n+$/, '');
}

/**
 * A section with one block replaced and the three algorithms after it.
 *
 * @param {string} text - the section
 * @param {string} starts - what the block to replace starts with
 * @param {string} body - what replaces it
 * @param {string} after - what goes between the two comments
 * @returns {string} the section
 */
function replaced(text, starts, body, after) {
  log.debug("Entering replaced().");
  let done = false;
  const out = text.replace(
    /\n*<!-- algorithms -->[\s\S]*?<!-- \/algorithms -->/, '').replace(
    /```(text|xml)\n([\s\S]*?)\n```/g, function (all, kind, old) {
    if (done || old.indexOf(starts) !== 0) {
      return all;
    }
    done = true;
    return '```' + kind + '\n' + body + '\n```';
  });
  if (!done) {
    log.debug("Leaving replaced(). Nothing to replace.");
    throw new Error('no block starting ' + starts + ' under ' +
                    text.split('\n')[0]);
  }
  log.debug("Leaving replaced().");
  return out.replace(/\n*$/, '\n\n') + '<!-- algorithms -->\n\n' + after +
         '\n\n<!-- /algorithms -->\n\n';
}

/**
 * The three signatures of an XML document.
 *
 * @param {object} by - the samples by family
 * @returns {string} the markdown
 */
function xmlAlgorithms(by) {
  log.debug("Entering xmlAlgorithms().");
  const lines = ['**The same document in three algorithms:**', '',
    '| | `SignatureMethod` | Signature | Whole document |',
    '|---|---|---|---|'];
  FAMILIES.forEach(function (family) {
    const one = by[family];
    const value = /<ds:SignatureValue[^>]*>([^<]+)</.exec(one.xml)[1];
    lines.push('| ' + TITLES[family] + ' | `' + one.signatureMethods[0] +
      '` | ' + Buffer.from(value, 'base64').length.toLocaleString('en-US') +
      ' bytes | ' + one.length.toLocaleString('en-US') + ' characters |');
  });
  ['hybrid', 'postQuantum'].forEach(function (family) {
    lines.push('', '*' + TITLES[family] + ', the first signature:*', '',
      '```xml', pretty(/<ds:Signature [\s\S]*?<\/ds:Signature>/
        .exec(by[family].xml)[0]), '```');
  });
  log.debug("Leaving xmlAlgorithms().");
  return lines.join('\n');
}

/**
 * Reads the captures and rewrites the page.
 *
 * @returns {void}
 */
function main() {
  log.debug("Entering main().");
  const page = process.argv[2];
  const from = process.argv[3];
  const captured = {};
  const sizes = {};
  FAMILIES.forEach(function (family) {
    captured[family] = JSON.parse(fs.readFileSync(from + '/jose-' + family +
      '.json', 'utf8')).samples;
    sizes[family] = JSON.parse(fs.readFileSync(from + '/certs-' + family +
      '/sizes.json', 'utf8'));
  });
  // Cut at every heading outside a fenced block.
  const parts = [[]];
  let fenced = false;
  fs.readFileSync(page, 'utf8').split('\n').forEach(function (line) {
    if (/^```/.test(line)) {
      fenced = !fenced;
    }
    if (!fenced && /^##+ /.test(line)) {
      parts.push([]);
    }
    parts[parts.length - 1].push(line);
  });
  const find = function (heading) {
    const at = parts.findIndex(function (one) {
      return one[0] === heading;
    });
    if (at < 0) {
      throw new Error('no heading ' + heading);
    }
    return at;
  };
  const families = function (name) {
    const by = {};
    FAMILIES.forEach(function (family) {
      by[family] = captured[family][name][family];
    });
    return by;
  };
  const put = function (at, text) {
    // Every section ends with one blank line, before the next heading.
    parts[at] = (text.replace(/\n*$/, '') + '\n').split('\n');
  };
  SECTIONS.forEach(function (row) {
    const at = find(row[0]);
    put(at, section(parts[at].join('\n'), families(row[1]), row[2]));
  });
  Object.keys(EVENTS).forEach(function (name) {
    const at = find('#### ' + name);
    put(at, parts[at].join('\n').replace(/```json\n[\s\S]*?\n```/,
      function () {
        return json(captured.classical['set:' + EVENTS[name]].classical
          .payload);
      }));
  });
  const enrolled = {};
  ['acme', 'scep', 'offer', 'jwtsvid'].forEach(function (name) {
    enrolled[name] = JSON.parse(fs.readFileSync(from + '/certs-classical/' +
      name + '.json', 'utf8'));
  });
  singles(captured.classical, enrolled).forEach(function (row) {
    const at = find(row[0]);
    put(at, blocksOf(parts[at].join('\n'), row[1]));
  });
  const disclosures = captured.classical.sdJwtVc.classical.encoded.split('~')
    .slice(1, -1).map(function (one) {
      return JSON.parse(Buffer.from(one, 'base64url').toString('utf8'));
    });
  const sd = find('### SD-JWT VC (`dc+sd-jwt`)');
  put(sd, parts[sd].join('\n').replace(
    /(\*Disclosures, decoded:\*\n\n)```json\n[\s\S]*?\n```/,
    function (all, lead) {
      return lead + '```json\n' + disclosures.map(function (one) {
        return JSON.stringify(one);
      }).join('\n') + '\n```';
    }));
  XML.forEach(function (row) {
    const at = find(row[0]);
    const by = families(row[1]);
    put(at, replaced(parts[at].join('\n'), row[2],
                     pretty(by.classical.xml), xmlAlgorithms(by)));
  });
  // The envelope around the WS-Trust JWT, from the request that JWT came
  // back on, so the two sections show one token. It has one algorithm.
  const envelope = find('### WS-Trust RSTR carrying a JWT');
  put(envelope, parts[envelope].join('\n').replace(
    /```xml\n[\s\S]*?\n```/, function () {
      return '```xml\n' + pretty(captured.classical.wstrustJwt.classical
        .response) + '\n```';
    }));
  CERTIFICATES.forEach(function (row) {
    const at = find(row[0]);
    const lines = ['| Authorities | Signed with | Size (DER) |',
                   '|---|---|---|'];
    FAMILIES.forEach(function (family) {
      const one = sizes[family][row[1]];
      lines.push('| ' + TITLES[family] + ' | ' + one.algorithm + ' | ' +
                 one.bytes.toLocaleString('en-US') + ' bytes |');
    });
    put(at, replaced(parts[at].join('\n'), row[2], dump(fs.readFileSync(
      from + '/certs-classical/' + row[1] + '.txt', 'utf8').replace(
      /^[\s\S]*?(?=(Certificate|OCSP Response Data):|Certificate Rev)/, '')),
      lines.join('\n')));
  });
  fs.writeFileSync(page, parts.map(function (one) {
    return one.join('\n');
  }).join('\n'));
  log.info('wrote ' + page);
  log.debug("Leaving main().");
}

main();
