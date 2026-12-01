// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/script_integrity.js
// ===========================================================================
// EVERY PAGE THAT RUNS A SCRIPT NAMES IT BY ITS HASH AND THIS RESPONSE'S
// NONCE, NEVER BY 'self' (ASVS 5.0.0 3.4.3, #2402).
//
//   A. `common/script_integrity.ts` alone: the integrity value is the SHA-384
//      of the bytes, computed here independently with node's crypto; one
//      changed byte is another value; a set's policy is its nonce and the
//      hashes IT drew, a set that drew nothing is `'none'`, a nonce is fresh
//      each set; and A10-A12: markup carrying a nonce or a hash of its own,
//      put into a document beside the drawn tags (a shell's own content), is
//      never in the policy, and a document nothing bound admits nothing.
//   B. The whole stack in a child, over HTTP. For every static surface's
//      shell (the front door, the console, the portal, the reports
//      application, the sign-in screen, the sign-out, the federation
//      landing page and the seven description pages) and for each script it
//      draws: the tag carries `integrity` and `nonce`; the integrity is the
//      SHA-384 of the bytes the tag's own path serves, fetched and hashed
//      here; the policy's `script-src` is the tag's nonce and the tags'
//      hashes, with no `'self'`, `'unsafe-inline'` or `'strict-dynamic'`,
//      and `frame-ancestors` kept; two responses carry two nonces.
//   C. The server-drawn pages with one named script (the four auto-post
//      forms and the fragment page): each script route's bytes hash to the
//      value the module draws (`ScriptIntegrity.of()` of the same constant).
//   D. Over HTTP, a form_post answer whose `state` carries script markup
//      with a nonce and an integrity value of its own: the policy names the
//      page's one drawn nonce and hash and nothing the request brought; and,
//      as source, each of the five senders builds `script-src` from the
//      `ScriptSet` it drew through, never from the page (which carries a
//      RelayState, a TARGET, a `wctx`, a `state` or a `redirect_uri`).
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'script_integrity',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

/**
 * The child process: builds the stack, listens, and asks.
 *
 * @returns {void}
 */
function childMain() {
  const ROOT_DIR = process.env.SRI_ROOT;
  const OUT = process.env.SRI_OUT;
  const http = require('http');
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const sha384 = function (bytes) {
    return 'sha384-' + nodeCrypto.createHash('sha384').update(bytes)
      .digest('base64');
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const SI = require(ROOT_DIR + '/common/script_integrity');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const get = function (p, accept) {
      return new Promise(function (resolve, reject) {
        const req = http.request({ port: port, host: '127.0.0.1',
          agent: false, method: 'GET', path: p,
          headers: { accept: accept || 'text/html',
                     'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) ' +
                       'Firefox/140.0' } }, function (res) {
          const parts = [];
          res.on('data', function (d) {
            parts.push(d);
          });
          res.on('end', function () {
            const body = Buffer.concat(parts);
            resolve({ status: res.statusCode, headers: res.headers,
                      body: body, text: body.toString('utf8') });
          });
        });
        req.on('error', reject);
        req.end();
      });
    };
    const scriptSrc = function (csp) {
      const m = /(?:^|;)\s*script-src ([^;]*)/.exec(String(csp || ''));
      return m ? m[1].trim().split(/\s+/) : [];
    };
    const tagsOf = function (html) {
      return (String(html).match(/<script\b[^>]*>/g) || []).map(function (t) {
        const get1 = function (name) {
          const m = new RegExp('\\s' + name + '="([^"]*)"').exec(t);
          return m ? m[1] : '';
        };
        return { tag: t, src: get1('src'), integrity: get1('integrity'),
                 nonce: get1('nonce') };
      });
    };

    // --- B. every static surface's shell ---------------------------------
    // The sign-in surface by `/authn/spnego`, whose shell needs no pending
    // sign-in (its status is RFC 4559's, not 200); `/xacml` is behind the
    // access policy by default, and its family's script is the other six's.
    const SHELLS = ['/', '/admin', '/portal', '/report', '/authn/spnego',
      '/logout?username=sri-nobody', '/federation', '/saml2', '/saml11',
      '/ssf', '/scim', '/spiffe', '/uma'];
    let checked = 0;
    for (const p of SHELLS) {
      const r = await get(p);
      const tags = tagsOf(r.text).filter(function (t) {
        return t.src;
      });
      if (!tags.length) {
        note(false, 'B. ' + p + ' answers a shell with a script',
             r.status + ' ' + r.text.slice(0, 160));
        continue;
      }
      checked += 1;
      const csp = String(r.headers['content-security-policy'] || '');
      const sources = scriptSrc(csp);
      const nonces = {};
      for (const t of tags) {
        nonces[t.nonce] = true;
        const served = await get(t.src.replace(/&amp;/g, '&'), '*/*');
        note(t.integrity && t.integrity === sha384(served.body),
             'B. ' + p + ': ' + t.src + ' carries the SHA-384 of the bytes ' +
             'its path serves', t.integrity + ' vs ' + sha384(served.body));
        note(t.nonce && sources.indexOf("'nonce-" + t.nonce + "'") >= 0 &&
             sources.indexOf("'" + t.integrity + "'") >= 0,
             'B. ' + p + ': the policy names ' + t.src + "'s nonce and hash",
             csp);
      }
      note(Object.keys(nonces).length === 1,
           'B. ' + p + ': one nonce for the response', Object.keys(nonces));
      note(sources.indexOf("'self'") < 0 &&
           sources.indexOf("'unsafe-inline'") < 0 &&
           sources.indexOf("'strict-dynamic'") < 0 &&
           /frame-ancestors/.test(csp) && /base-uri/.test(csp),
           'B. ' + p + ": no 'self', 'unsafe-inline' or 'strict-dynamic', " +
           'and frame-ancestors and base-uri kept', csp);
      const again = await get(p);
      const second = tagsOf(again.text).filter(function (t) {
        return t.src;
      });
      note(second.length && second[0].nonce !== tags[0].nonce &&
           second[0].integrity === tags[0].integrity,
           'B. ' + p + ': a second response has a fresh nonce and the same ' +
           'hash');
    }
    note(checked === SHELLS.length,
         'B. every listed surface answered a shell', checked);

    // A changed bundle would not match the value a shell carries.
    const home = tagsOf((await get('/')).text).filter(function (t) {
      return t.src;
    }).pop();
    const bytes = Buffer.from((await get(home.src, '*/*')).body);
    bytes[0] = bytes[0] ^ 1;
    note(sha384(bytes) !== home.integrity,
         'B. one changed byte of the served bundle would not match');

    // --- C. the server-drawn pages' scripts ----------------------------
    const constants = {
      '/wsfed/autopost.js': 'wsfed',
      '/saml2/autopost.js': 'saml2',
      '/saml11/autopost.js': 'saml11',
      '/oauth2/autopost.js': 'oauth2',
      '/federation/fragment.js': 'federation'
    };
    for (const p of Object.keys(constants)) {
      const r = await get(p, '*/*');
      note(r.status === 200 && r.body.length > 0 &&
           SI.of(r.text) === sha384(r.body),
           'C. ' + p + "'s served bytes hash to the value its page draws",
           r.status);
    }

    // --- D. a caller's value in the page is not in its policy -----------
    const applications = require(ROOT_DIR + '/common/applications');
    const made = applications.createApplication({ identifier: 'sri-fp',
      protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: 'sri-fp', oauthTokenEndpointAuthMethod: 'none',
                oauthAllowedScope: ['openid'], oauthResponseMode: ['query'],
                oauthRedirectUri: 'https://sri-fp.example/cb' } });
    const evilHash = 'sha384-' + nodeCrypto.createHash('sha384')
      .update('evil()').digest('base64');
    const injection = '"><script nonce="evilnonce0000000000000" ' +
      'integrity="' + evilHash + '" src="//evil.example/x.js"></script>';
    const posted = await get('/oauth2/authorize?client_id=sri-fp' +
      '&redirect_uri=' + encodeURIComponent('https://sri-fp.example/cb') +
      '&scope=openid&nonce=n&response_type=code&response_mode=form_post' +
      '&state=' + encodeURIComponent(injection));
    const csp = String(posted.headers['content-security-policy'] || '');
    const drawn = tagsOf(posted.text).filter(function (t) {
      return t.src;
    });
    note(made.ok && posted.status === 200 && /<form method="post"/.test(
           posted.text) && drawn.length === 1 &&
         scriptSrc(csp).join(' ') === "'nonce-" + drawn[0].nonce + "' '" +
           drawn[0].integrity + "'" &&
         csp.indexOf('evilnonce') < 0 && csp.indexOf(evilHash) < 0,
         'D1. a form_post answer echoing a state with its own nonce and hash ' +
         'names only the drawn script in its policy',
         posted.status + ' ' + csp + ' ' + posted.text.slice(0, 300));
    // As source: every sender builds script-src from its own set.
    const SENDERS = [
      ['oauth-oidc/oauth2.ts', 'form_post'],
      ['saml/saml2_sso.ts', 'the POST binding (RelayState)'],
      ['saml/saml11_sso.ts', 'Browser/POST (TARGET)'],
      ['ws-federation/wsfed.ts', 'the sign-in response (wctx)'],
      ['federation/federation_sp.ts', 'the fragment page']];
    for (const one of SENDERS) {
      const text = fs.readFileSync(ROOT_DIR + '/' + one[0]
        .replace(/\.ts$/, '.js'), 'utf8');
      note(/'script-src': scripts\.sources\(\)/.test(text) &&
           !/ScriptIntegrity\.sources\(/.test(text),
           'D2. ' + one[1] + "'s script-src is the set it drew through, " +
           'never read off the page', one[0]);
    }

    fs.writeFileSync(OUT, JSON.stringify(findings));
    server.close();
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the probe ran', (e && e.stack) || e);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

/**
 * Runs part A in process and part B and C in a child.
 *
 * @param {object} t - the runner's checker
 * @returns {Promise<void>}
 */
async function run(t) {
  log.debug("Entering run().");
  // --- A. the library alone ----------------------------------------------
  const SI = require('../common/script_integrity');
  const text = 'console.log("a script");\n';
  const own = 'sha384-' + nodeCrypto.createHash('sha384').update(text)
    .digest('base64');
  t.equal(SI.of(text), own, 'A1. the integrity value is SHA-384, base64');
  t.equal(SI.of(Buffer.from(text)), own,
          'A2. the same bytes as a Buffer give the same value');
  t.check(SI.of(text.replace('a', 'b')) !== own,
          'A3. one changed character is another value');
  const set1 = SI.scripts();
  const set2 = SI.scripts();
  const n1 = set1.nonce;
  t.check(/^[A-Za-z0-9_-]{22,}$/.test(n1) && n1 !== set2.nonce,
          'A4. a nonce is 128 bits, base64url, fresh each set', n1);
  const first = set1.tag('/a.js', own, true);
  set1.tag('/b.js', SI.of('x'));
  set1.tag('/a.js', own);
  t.equal(set1.sources(), "'nonce-" + n1 + "' '" + own + "' '" +
          SI.of('x') + "'",
          'A5. a set\'s policy is its nonce and each hash it drew once, in ' +
          'order');
  t.equal(set2.sources(), "'none'",
          'A6. a set that drew no script is \'none\'');
  t.check(/^<script src="\/a\.js" defer integrity="sha384-[^"]+" nonce="/
            .test(first),
          'A7. the tag carries src, defer, integrity and nonce');
  // A value that is not an integrity value this module could compute is
  // neither drawn nor admitted.
  const set3 = SI.scripts();
  const odd = set3.tag('/c.js', "sha384-x' 'unsafe-inline");
  t.check(odd.indexOf('integrity') < 0 &&
          set3.sources() === "'nonce-" + set3.nonce + "'",
          'A7b. an integrity value of the wrong shape is not drawn or admitted',
          odd + ' / ' + set3.sources());
  t.equal(SI.forPath('/sri-never-registered.js'), '',
          'A8. a path nobody registered has no integrity value');
  SI.register('/sri-test.js', function () {
    return text;
  });
  t.equal(SI.forPath('/sri-test.js?v=1'), own,
          'A9. a registered path answers its bytes\' value, query ignored');

  // A10-A12. MARKUP IN A DOCUMENT NEVER AUTHORISES ITSELF. A shell's own
  // content (here its `loading` markup, which a surface draws) carries a
  // script tag with a nonce and an integrity value of an attacker's choosing;
  // the policy is still the nonce and hashes the shell drew.
  const ShellDocument = require('../common/shell_document');
  const evilHash = 'sha384-' + nodeCrypto.createHash('sha384')
    .update('evil()').digest('base64');
  const injected = '<script nonce="evilnonce0000000000000" ' +
    'src="//evil.example/x.js" integrity="' + evilHash + '"></script>';
  const html = ShellDocument.document({ title: 'T', script: '/sri-test.js',
    stylesheets: ['/x.css'], open: '<div>', close: '</div>',
    noscript: '<p>N</p>', loading: injected, footer: false,
    browserCheck: false });
  const policy = ShellDocument.policy({ contentSecurityPolicy: function (d) {
    return d['script-src'];
  } }, undefined, html);
  t.check(html.indexOf(injected) > 0 && policy.indexOf('evilnonce') < 0 &&
          policy.indexOf(evilHash) < 0 &&
          /^'nonce-[A-Za-z0-9_-]+' 'sha384-[^']+'$/.test(policy) &&
          policy.indexOf(own) > 0,
          'A10. markup with its own nonce and hash in a shell is not in its ' +
          'policy; the shell\'s drawn nonce and hash are', policy);
  t.equal(SI.boundTo(html + ' '), "'none'",
          'A11. a document no drawing bound admits no script');
  t.equal(SI.boundTo(injected), "'none'",
          'A12. nor does markup that only looks like a tag');

  // --- B and C. the stack, in a child ---------------------------------
  const out = path.join(os.tmpdir(), 'sri-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  SRI_ROOT: ROOT, SRI_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'script_integrity',
  describe: 'every page that runs a script names it by its SHA-384 and this ' +
            'response\'s nonce, never by \'self\'',
  run: run
};
