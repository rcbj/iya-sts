// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/console_runtime.js
//
// ---------------------------------------------------------------------------
// THE STATIC CONSOLE'S RUNTIME, DRIVEN IN NODE AGAINST THE REAL SERVICE
// (#446, step 5).
//
// `admin-ui/web_runtime.ts` takes every browser object through its
// constructor, so here it is given node's own `fetch` and WebCrypto, and
// stand-ins for the location, the history, the document and sessionStorage,
// and pointed at this service over HTTP — in a CHILD PROCESS with the whole
// stack, where the seeded console is declared a PUBLIC client (as the
// cutover will seed it) and allowed the password grant, so a token can be
// had without the sign-in screen. What is held:
//
//   1. Signing in begins with PKCE (S256), the realm's own authorize
//      endpoint, `resource` naming its `/admin-api`, and the verifier and the
//      state kept for the callback — and a callback whose state does not
//      match is not redeemed: a fresh sign-in begins.
//   2. The runtime's own DPoP proofs are accepted: a token it asks for is
//      DPoP-bound to its key, and `/admin-api/me` answers it as the person.
//   3. A `use_dpop_nonce` refusal is retried once, with the nonce the server
//      sent in the proof.
//   4. A console path is drawn in the frame, from its operation's answer.
//   5. A POST form goes to the operation that mirrors it, and the page is
//      drawn again with the answer in the strip; a form no operation
//      mirrors is refused without a request.
//   6. A drill-down's way up names its section and keeps the list's state.
//   7. A tab survives: a page drawn at an address with a fragment makes it
//      the `:target` again (a panel drawn after the navigation is not), and
//      an act returns to the tab its form was on.
//   8. The application's SAML metadata form sends a file, the selected
//      family, and an empty paste field through the mirrored API operation.
//   9. The Verifiable Credentials page composes all six tabs, and forwards
//      status paging to its operation.
//  10. Protocols → Cert issuance asks each tab's operation with that
//      operation's own names (`estCertificatesPage` is EST's
//      `certificatesPage`), and every tab and SPIFFE sub-tab is drawn.
// ---------------------------------------------------------------------------

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'console_runtime',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.AG_ROOT;
  const OUT = process.env.AG_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function claimsOf(jwt) {
    try {
      return JSON.parse(Buffer.from(String(jwt).split('.')[1], 'base64url')
        .toString('utf8'));
    } catch (e) {
      // Not a JWT; the finding that reads it reports that.
      return { unreadable: String((e && e.message) || e) };
    }
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const realms = require(ROOT_DIR + '/common/realms');
    const rbac = require(ROOT_DIR + '/admin-ui/admin_rbac');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const ConsoleRuntime = require(ROOT_DIR + '/admin-ui/web_runtime');

    const stamp = String(process.pid);
    const WRITER = 'cr-writer-' + stamp;
    const CONSOLE = 'sts-admin-console';
    ldap.createUser(WRITER, { invent: false });
    realms.run(realms.DEFAULT_REALM, function () {
      rbac.grant(WRITER, 'write', { via: 'test' });
    });
    // The console as the cutover seeds it: public, DPoP-bound — and, here
    // alone, allowed the password grant so no sign-in screen is needed.
    const document = Object.assign({}, applications.registrationOf(CONSOLE), {
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token', 'password'] });
    delete document.client_secret;
    delete document.client_secret_expires_at;
    applications.updateRegistration(CONSOLE, document);
    applications.updateApplication(CONSOLE, {
      attribute: 'oauthTokenEndpointAuthMethod', mode: 'remove',
      value: 'private_key_jwt' });

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const origin = 'http://127.0.0.1:' + port;

    // THE BROWSER'S OBJECTS, AS STAND-INS where node has none.
    const makeEnv = function (pathname, search, fetchImpl) {
      const assigned = [];
      const replaced = [];
      const store = {};
      const location = {
        origin: origin, pathname: pathname, search: search || '', hash: '',
        get href() {
          return origin + this.pathname + this.search + this.hash;
        },
        assign: function (url) {
          assigned.push(url);
        },
        // A navigation in place, as the browser's: recorded, and the
        // address it names is where the location now is.
        replace: function (url) {
          replaced.push(url);
          const u = new URL(url, origin);
          location.pathname = u.pathname;
          location.search = u.search;
          location.hash = u.hash;
        }
      };
      const move = function (_s, _t, url) {
        const u = new URL(url, origin);
        location.pathname = u.pathname;
        location.search = u.search;
        location.hash = u.hash;
      };
      const doc = { title: '', body: { innerHTML: '' },
                    querySelectorAll: function () { return []; },
                    addEventListener: function () {} };
      return {
        assigned: assigned, replaced: replaced, store: store,
        env: {
          fetch: fetchImpl || fetch, crypto: globalThis.crypto,
          location: location,
          history: { pushState: move, replaceState: move },
          document: doc,
          sessionStorage: {
            getItem: function (k) {
              return Object.prototype.hasOwnProperty.call(store, k)
                ? store[k] : null;
            },
            setItem: function (k, v) { store[k] = String(v); },
            removeItem: function (k) { delete store[k]; }
          },
          formDataOf: function (form) {
            const data = {
              entries: [],
              append: function (name, value) {
                this.entries.push({ name: name, value: value });
              },
              delete: function (name) {
                this.entries = this.entries.filter(function (one) {
                  return one.name !== name;
                });
              },
              forEach: function (callback) {
                this.entries.slice().forEach(function (one) {
                  callback(one.value, one.name);
                });
              }
            };
            Object.keys(form.fields).forEach(function (name) {
              data.append(name, form.fields[name]);
            });
            return data;
          }
        }
      };
    };
    const signedIn = async function (runtime) {
      const answer = await runtime.tokenRequest({
        grant_type: 'password', username: WRITER, password: 'anything',
        // The console's own scope too (#454): its frame and its form table
        // are its own operations, under /admin-api/console.
        scope: 'openid admin:read admin:write admin:console',
        client_id: CONSOLE,
        resource: runtime.resource() });
      if (answer.status === HttpStatus.OK) {
        runtime.keepTokens(answer.json);
      }
      return answer;
    };

    // --- 1. sign-in begins, and a callback that is not ours is refused ---
    let one = makeEnv('/admin/users', '?q=a');
    let runtime = new ConsoleRuntime(one.env);
    await runtime.route();
    const to = new URL(one.assigned[0] || 'http://x/', origin);
    const saved = JSON.parse(one.store['sts-console-signin'] || '{}');
    note(to.pathname === '/oauth2/authorize' &&
         to.searchParams.get('client_id') === CONSOLE &&
         to.searchParams.get('code_challenge_method') === 'S256' &&
         !!to.searchParams.get('code_challenge') &&
         to.searchParams.get('resource') === origin + '/admin-api' &&
         to.searchParams.get('redirect_uri') === origin + '/admin/callback' &&
         to.searchParams.get('state') === saved.state && !!saved.verifier &&
         saved.returnTo === '/admin/users?q=a',
         '1a. with no token, a page begins a sign-in: PKCE S256, the ' +
         'realm\'s authorize endpoint, resource its /admin-api, and the ' +
         'verifier and state kept for the callback', one.assigned[0]);
    one.env.location.pathname = '/admin/callback';
    one.env.location.search = '?code=abc&state=not-the-state';
    runtime = new ConsoleRuntime(one.env);
    await runtime.route();
    // Since 1179ebc4 such a callback starts a FRESH sign-in rather than
    // drawing a refusal: a wallet or passkey return tab holds no PKCE
    // record, and the session it made is already in this browser.
    const restarted = new URL(one.assigned[1] || 'http://x/', origin);
    const fresh = JSON.parse(one.store['sts-console-signin'] || '{}');
    note(one.assigned.length === 2 &&
         restarted.pathname === '/oauth2/authorize' &&
         !!fresh.state && fresh.state !== saved.state &&
         fresh.verifier !== saved.verifier &&
         restarted.searchParams.get('state') === fresh.state,
         '1b. a callback whose state is not the one kept redeems nothing: ' +
         'the kept values are spent and a fresh sign-in begins',
         one.assigned[1]);

    // --- 2. its proofs are accepted ---
    const two = makeEnv('/admin', '');
    runtime = new ConsoleRuntime(two.env);
    const issued = await signedIn(runtime);
    const claims = claimsOf((issued.json || {}).access_token);
    const me = await runtime.apiJson('GET', '/admin-api/me');
    note(issued.status === HttpStatus.OK &&
         String(issued.json.token_type || '').toLowerCase() === 'dpop' &&
         !!(claims.cnf && claims.cnf.jkt) && me && me
           .status === HttpStatus.OK &&
         me.json.caller && me.json.caller.name === WRITER &&
         me.json.write === true,
         '2. a token the runtime asks for is DPoP-bound to its key, and ' +
         '/admin-api/me answers its proof as the person',
         issued.status + ' ' + JSON.stringify(claims.cnf || null) + ' ' +
         (me ? me.status + ' ' + JSON.stringify(me.json).slice(0, 160)
             : 'no answer'));

    // --- 2b, 2c. a start that fails says so ---
    // Until 2026-12-24 the page stood on "Signing in…" and said nothing.
    const busy = makeEnv('/admin/users', '', async function (url, init) {
      return String(url).indexOf('/admin-api/console/operations') >= 0
        ? new Response('{"error":"temporarily_unavailable"}', {
          status: HttpStatus.SERVICE_UNAVAILABLE })
        : fetch(url, init);
    });
    runtime = new ConsoleRuntime(busy.env);
    await signedIn(runtime);
    await runtime.route();
    note(/answered 503/.test(busy.env.document.body.innerHTML),
         '2b. a list of operations that is refused is said on the page',
         busy.env.document.body.innerHTML.slice(0, 300));
    const cut = makeEnv('/admin/users', '', async function (url, init) {
      if (String(url).indexOf('/admin-api/me') >= 0) {
        throw new TypeError('the connection was closed');
      }
      return fetch(url, init);
    });
    runtime = new ConsoleRuntime(cut.env);
    await signedIn(runtime);
    let thrown = '';
    await runtime.start().catch(function (e) {
      thrown = String((e && e.message) || e);
    });
    note(/connection was closed/.test(thrown) &&
         /could not be drawn/.test(cut.env.document.body.innerHTML) &&
         /connection was lost while \/admin-api\/me was read/.test(
           cut.env.document.body.innerHTML),
         '2c. and so is a request that got no answer, which the browser ' +
         'still records', thrown + ' ' +
         cut.env.document.body.innerHTML.slice(0, 400));

    // --- 3. a nonce is asked for once, and sent ---
    let refused = false;
    const proofs = [];
    const nonceFetch = async function (url, init) {
      if (String(url).indexOf('/admin-api/') >= 0) {
        proofs.push(init.headers.DPoP);
        if (!refused) {
          refused = true;
          return new Response('', { status: HttpStatus.UNAUTHORIZED, headers: {
            'WWW-Authenticate': 'DPoP error="use_dpop_nonce"',
            'DPoP-Nonce': 'nonce-from-the-server' } });
        }
      }
      return fetch(url, init);
    };
    const three = makeEnv('/admin', '', nonceFetch);
    runtime = new ConsoleRuntime(three.env);
    await signedIn(runtime);
    const again = await runtime.apiJson('GET', '/admin-api/me');
    note(again && again.status === HttpStatus.OK && proofs.length === 2 &&
         !claimsOf(proofs[0]).nonce &&
         claimsOf(proofs[1]).nonce === 'nonce-from-the-server',
         '3. a use_dpop_nonce refusal is retried once, with the nonce the ' +
         'server sent in the proof',
         (again ? again.status : 'none') + ' ' + proofs.length + ' ' +
         JSON.stringify(proofs.map(function (p) {
           return claimsOf(p).nonce || null;
         })));

    // --- 4. a page is drawn in the frame ---
    const four = makeEnv('/admin/users', '');
    runtime = new ConsoleRuntime(four.env);
    await signedIn(runtime);
    await runtime.route();
    const html = four.env.document.body.innerHTML;
    note(/^<div class="shell">/.test(html) && /<h1>Users<\/h1>/.test(html) &&
         html.indexOf('Iya-STS admin') >= 0 &&
         html.indexOf(WRITER) >= 0,
         '4. /admin/users is drawn in the console\'s frame from ' +
         'GET /admin-api/users', html.slice(0, 200));

    // --- 5. a form goes to its operation; one with none is refused ---
    await runtime.submit({ getAttribute: function (name) {
      return name === 'action' ? '/admin/users' : '';
    }, fields: { action: 'clear-email-factor', user: WRITER } }, null);
    const after = four.env.location.search;
    note(/^\?(notice|error)=/.test(after) &&
         after.indexOf('no%20%2Fadmin-api%20operation') < 0 &&
         /<h1>Users<\/h1>/.test(four.env.document.body.innerHTML),
         '5a. a POST form is sent to the operation that mirrors it, and ' +
         'the page is drawn again with the answer in the strip',
         decodeURIComponent(after).slice(0, 200));
    let asked = 0;
    const counting = async function (url, init) {
      if (init && init.method === 'POST' &&
          String(url).indexOf('/admin-api/') >= 0) {
        asked++;
      }
      return fetch(url, init);
    };
    const five = makeEnv('/admin/users', '', counting);
    runtime = new ConsoleRuntime(five.env);
    await signedIn(runtime);
    await runtime.route();
    await runtime.submit({ getAttribute: function (name) {
      return name === 'action' ? '/admin/users' : '';
    }, fields: { action: 'no-such-act' } }, null);
    note(asked === 0 &&
         /no %2Fadmin-api operation|no%20%2Fadmin-api%20operation/
           .test(five.env.location.search),
         '5b. a form no operation mirrors is refused, and nothing is sent',
         asked + ' ' + decodeURIComponent(five.env.location.search)
           .slice(0, 200));

    // --- 6. a drill-down's way up ---
    const six = makeEnv('/admin/users', '?user=' + WRITER + '&q=cr');
    runtime = new ConsoleRuntime(six.env);
    await signedIn(runtime);
    await runtime.route();
    const drilled = six.env.document.body.innerHTML;
    note(drilled.indexOf('href="/admin/users?q=cr"') >= 0 &&
         drilled.indexOf('<h1>Users ' + WRITER + '</h1>') >= 0,
         '6. a drill-down is titled for its item and its trail goes back ' +
         'to the list as it was filtered', drilled.slice(0, 300));

    // --- 6z. the startup goes together, and its catalogs are static (#1333) -
    {
      let inFlight = 0;
      let peak = 0;
      let catalogFiles = 0;
      let together = null;
      const allAsked = new Promise(function (resolve) {
        together = resolve;
      });
      const counting = async function (url, init) {
        const address = String(url);
        const toApi = address.indexOf('/admin-api/') >= 0;
        if (address.indexOf('/web/locales/console-all/') >= 0) {
          catalogFiles += 1;
        }
        if (toApi) {
          inFlight += 1;
          peak = Math.max(peak, inFlight);
          if (peak >= 3) {
            together();
          }
        }
        try {
          // No answer before the third has been asked: each request signs
          // its DPoP proof first, and on a slow machine the first answer
          // came back before the third proof was signed. A startup that
          // asks one after another waits out the limit and fails.
          if (toApi) {
            await Promise.race([allAsked, new Promise(function (resolve) {
              setTimeout(resolve, 5000);
            })]);
          }
          return await fetch(url, init);
        } finally {
          if (toApi) {
            inFlight -= 1;
          }
        }
      };
      const started = makeEnv('/admin', '', counting);
      runtime = new ConsoleRuntime(started.env);
      await signedIn(runtime);
      await runtime.route();
      note(peak >= 3 && catalogFiles >= 1 &&
           !!runtime.shell.locale.catalogs.en &&
           Object.keys(runtime.shell.locale.catalogs.en).length > 1000,
           '6z. the shell, the person and the form table are asked together, ' +
           'and the catalogs come from the static file',
           'peak ' + peak + ', catalog files ' + catalogFiles);
    }

    // --- 6y. another language takes its catalogs from the files too -------
    {
      let answered = null;
      let files = 0;
      const listening = async function (url, init) {
        const res = await fetch(url, init);
        if (String(url).indexOf('/admin-api/console/language') >= 0) {
          answered = await res.clone().text();
        }
        files += String(url).indexOf('/web/locales/console-all/') >= 0 ? 1 : 0;
        return res;
      };
      const chosen = makeEnv('/admin', '', listening);
      runtime = new ConsoleRuntime(chosen.env);
      await signedIn(runtime);
      await runtime.route();
      files = 0;
      await runtime.setLanguage('ar-EG');
      note(answered && answered.length < 20000 && files >= 1 &&
           runtime.t.dir === 'rtl' &&
           Object.keys(runtime.shell.locale.catalogs.ar).length > 1000,
           '6y. a language chosen is drawn from the static files, and the ' +
           'answer to the choice carries no catalog',
           String(answered && answered.length) + ' characters, ' + files +
           ' file(s), ' + runtime.t.lang);
      await runtime.setLanguage('');
      note(runtime.t.dir === 'ltr', '6y. and the browser\'s again',
           runtime.t.lang);
    }

    // --- 7. a tab survives the drawing and the act ---
    const seven = makeEnv('/admin/users', '');
    seven.env.location.hash = '#tab-config';
    runtime = new ConsoleRuntime(seven.env);
    await signedIn(runtime);
    await runtime.route();
    note(seven.replaced.length === 1 &&
         seven.replaced[0] === '/admin/users#tab-config',
         '7a. a page drawn at an address with a fragment navigates to it ' +
         'again, so the tab\'s panel is the :target of the page drawn',
         JSON.stringify(seven.replaced));
    await runtime.submit({ getAttribute: function (name) {
      return name === 'action' ? '/admin/users' : '';
    }, fields: { action: 'clear-email-factor', user: WRITER } }, null);
    note(seven.env.location.hash === '#tab-config' &&
         /^\?(notice|error)=/.test(seven.env.location.search) &&
         seven.replaced[seven.replaced.length - 1] ===
           '/admin/users' + seven.env.location.search + '#tab-config',
         '7b. an act returns to the tab its form was on, with its answer ' +
         'in the strip', JSON.stringify(seven.replaced) + ' ' +
           seven.env.location.href);

    // --- 8. metadata files use the selected family's API operation ---------
    const metadataId = 'https://console-' + stamp + '.test/saml';
    const metadataApp = applications.createApplication({
      identifier: metadataId, kind: 'saml2-service-provider',
      protocol: 'SAML 2.0 and SAML 1.1',
      protocols: ['saml2', 'saml11'],
      fields: { samlEntityId: metadataId } });
    const metadataEnv = makeEnv('/admin/applications',
      '?application=' + encodeURIComponent(metadataId));
    metadataEnv.env.location.hash = '#cfg-saml11';
    runtime = new ConsoleRuntime(metadataEnv.env);
    await signedIn(runtime);
    await runtime.route();
    const saml11Metadata = '<md:EntityDescriptor xmlns:md="' +
      'urn:oasis:names:tc:SAML:2.0:metadata" entityID="' + metadataId +
      '"><md:SPSSODescriptor protocolSupportEnumeration="' +
      'urn:oasis:names:tc:SAML:1.1:protocol">' +
      '<md:AssertionConsumerService index="0" isDefault="true" ' +
      'Binding="urn:oasis:names:tc:SAML:1.0:profiles:artifact-01" ' +
      'Location="https://sp.console.test/SAML/Artifact"/>' +
      '</md:SPSSODescriptor></md:EntityDescriptor>';
    const file = { name: 'sp-metadata.xml',
                   size: Buffer.byteLength(saml11Metadata),
                   text: async function () { return saml11Metadata; } };
    await runtime.submit({
      getAttribute: function (name) {
        if (name === 'action') {
          return '/admin/saml2#cfg-saml11';
        }
        return name === 'enctype' ? 'multipart/form-data' : '';
      },
      fields: { action: 'upload-metadata', family: 'saml11',
        sp: metadataId, document: '', file: file }
    }, null);
    const consumed = applications.get(metadataId);
    const consumedEndpoints = [].concat(
      (consumed && consumed.fields.samlAcsEndpoint) || []).join(' ');
    const returnedQuery = new URLSearchParams(
      metadataEnv.env.location.search);
    note(metadataApp && metadataApp.ok && consumedEndpoints.indexOf(
      'https://sp.console.test/SAML/Artifact') >= 0 &&
      consumedEndpoints.indexOf(
        'urn:oasis:names:tc:SAML:1.0:profiles:artifact-01') >= 0 &&
      metadataEnv.env.location.hash === '#cfg-saml11' &&
      returnedQuery.get('application') === metadataId &&
      returnedQuery.has('notice') && !returnedQuery.has('error'),
      '8. a selected-family metadata file and empty paste field reach the ' +
      'mirrored operation and import the matching SAML 1.1 descriptor',
      consumedEndpoints + ' ' + metadataEnv.env.location.href);

    // --- 9. all VC tabs are present on the first draw; the status lists
    // are Monitoring → Verifiable Credentials since #752, paged there, and
    // the tab's old addresses land on it -------------------------------------
    const vcCalls = [];
    const vcEnv = makeEnv('/admin/vc', '', async function (url, init) {
      vcCalls.push(String(url));
      return fetch(url, init);
    });
    runtime = new ConsoleRuntime(vcEnv.env);
    await signedIn(runtime);
    await runtime.route();
    const vcHtml = vcEnv.env.document.body.innerHTML;
    note(!vcCalls.some(function (url) {
      return url.indexOf('/admin-api/vc-status') >= 0;
    }) &&
         vcHtml.indexOf('id="vc-tab-metadata"') >= 0 &&
         vcHtml.indexOf('id="vc-tab-oid4vci"') >= 0 &&
         vcHtml.indexOf('id="vc-tab-claims"') >= 0 &&
         vcHtml.indexOf('id="vc-tab-status"') < 0 &&
         vcHtml.indexOf('id="vc-tab-oid4vp"') >= 0 &&
         vcHtml.indexOf('id="vc-tab-verifier-request"') >= 0,
         '9a. the initial VC page draws its five tabs and does not ask for ' +
         'the status lists',
         vcCalls.join(' ') + ' ' + vcHtml.slice(0, 200));

    const monitorCalls = [];
    const pagedVcEnv = makeEnv('/admin/vc/monitor', '?page=2&per=5',
      async function (url, init) {
        monitorCalls.push(String(url));
        return fetch(url, init);
      });
    runtime = new ConsoleRuntime(pagedVcEnv.env);
    await signedIn(runtime);
    await runtime.route();
    const pagedStatus = monitorCalls.filter(function (url) {
      return url.indexOf('/admin-api/vc-status') >= 0;
    })[0] || '';
    const monitorHtml = pagedVcEnv.env.document.body.innerHTML;
    note(pagedStatus.indexOf('/admin-api/vc-status?page=2&per=5') >= 0 &&
         monitorHtml.indexOf('id="vc-monitor-tab-metadata"') >= 0 &&
         monitorHtml.indexOf('id="vc-monitor-tab-credentials"') >= 0 &&
         monitorHtml.indexOf('/oid4vci/status-lists/1') >= 0,
         '9b. Monitoring → Verifiable Credentials draws the status lists ' +
         'from GET /admin-api/vc-status, its paging forwarded',
         pagedStatus);

    const oldTabCalls = [];
    const oldTabEnv = makeEnv('/admin/vc', '', async function (url, init) {
      oldTabCalls.push(String(url));
      return fetch(url, init);
    });
    oldTabEnv.env.location.hash = '#vc-tab-status';
    runtime = new ConsoleRuntime(oldTabEnv.env);
    await signedIn(runtime);
    await runtime.route();
    note(oldTabEnv.env.location.pathname === '/admin/vc/monitor' &&
         oldTabEnv.env.location.hash === '' &&
         oldTabCalls.some(function (url) {
           return url.indexOf('/admin-api/vc-status') >= 0;
         }) &&
         oldTabEnv.env.document.body.innerHTML.indexOf(
           'id="vc-monitor-tab-credentials"') >= 0,
         '9c. the Credential status tab\'s old address, /admin/vc' +
         '#vc-tab-status, lands on Monitoring → Verifiable Credentials',
         oldTabEnv.env.location.href);

    const oldPageEnv = makeEnv('/admin/vc-status', '?page=2&per=5');
    runtime = new ConsoleRuntime(oldPageEnv.env);
    await signedIn(runtime);
    await runtime.route();
    note(oldPageEnv.env.location.pathname === '/admin/vc/monitor' &&
         oldPageEnv.env.location.search === '?page=2&per=5' &&
         oldPageEnv.env.document.body.innerHTML.indexOf(
           'id="vc-monitor-tab-metadata"') >= 0,
         '9d. and so does the page it was before the tabs, /admin/vc-status, ' +
         'its query kept',
         oldPageEnv.env.location.href);

    // --- 10. Cert issuance: each tab asked by its own names; old addresses -
    const certCalls = [];
    const certEnv = makeEnv('/admin/cert-issuance',
      '?per=5&estCertificatesPage=2&entriesQ=web',
      async function (url, init) {
        certCalls.push(String(url));
        return fetch(url, init);
      });
    runtime = new ConsoleRuntime(certEnv.env);
    await signedIn(runtime);
    await runtime.route();
    const certHtml = certEnv.env.document.body.innerHTML;
    const certAsked = function (operation) {
      return certCalls.filter(function (url) {
        return url.split('?')[0].slice(-operation.length) === operation;
      })[0] || '';
    };
    note(certAsked('/admin-api/est').indexOf('certificatesPage=2') >= 0 &&
         certAsked('/admin-api/est').indexOf('estCertificatesPage') < 0 &&
         certAsked('/admin-api/scep').indexOf('certificatesPage') < 0 &&
         certAsked('/admin-api/spiffe/entries').indexOf('q=web') >= 0 &&
         certAsked('/admin-api/spiffe/agents').indexOf('q=') < 0 &&
         ['cert-tab-metadata', 'cert-tab-acme', 'cert-tab-est',
          'cert-tab-scep', 'cert-tab-spiffe', 'cert-spiffe-overview',
          'cert-spiffe-entries', 'cert-spiffe-agents',
          'cert-spiffe-brokers'].every(function (id) {
           return certHtml.indexOf('id="' + id + '"') >= 0;
         }),
         '10a. each Cert issuance tab\'s operation is asked with its own ' +
         'names, and every tab and SPIFFE sub-tab is drawn',
         certCalls.join(' '));

    // --- 11. a new realm's administrator is drawn in the whole shell -----
    // (#2995) A realm made drops the shell, for its switcher; the page
    // drawn next is the answer's own (the administrator, shown once), and
    // it was drawn with no shell at all: no sidebar, and the gate unread,
    // so "This console is not protected" whatever the gate said.
    const shellOf = function (html) {
      return { sidebar: html.indexOf('href="/admin/users"') >= 0,
               open: html.indexOf('This console is not protected') >= 0 };
    };
    // Only a PRODUCT realm's administrator is given a password, and this
    // child is development; so the stand-in fetch adds one to the real
    // create's answer. What is held is how the runtime draws that answer —
    // the act itself runs, so the shell asked again does list the realm.
    const realmEnv = makeEnv('/admin/realms', '', async function (url, init) {
      const answer = await fetch(url, init);
      if (!(init && init.method === 'POST' &&
            /\/admin-api\/realms\/create$/.test(String(url).split('?')[0]))) {
        return answer;
      }
      const json = await answer.json();
      if (json && json.ok && !json.password) {
        json.password = 'shown-once-' + stamp;
      }
      return new Response(JSON.stringify(json), { status: answer.status,
        headers: { 'Content-Type': 'application/json' } });
    });
    runtime = new ConsoleRuntime(realmEnv.env);
    await signedIn(runtime);
    await runtime.route();
    const before = shellOf(realmEnv.env.document.body.innerHTML);
    const realmId = ('cr11-' + stamp).toLowerCase()
      .replace(/[^a-z0-9-]/g, '').slice(0, 30);
    await runtime.submit({ getAttribute: function (name) {
      return name === 'action' ? '/admin/realms' : '';
    }, fields: { action: 'create', id: realmId, name: 'Runtime eleven',
                 domain: realmId + '.example.com' } }, null);
    const madeHtml = realmEnv.env.document.body.innerHTML;
    const made = shellOf(madeHtml);
    note(madeHtml.indexOf('class="secret"') >= 0 && before.sidebar &&
         made.sidebar && made.open === before.open,
         '11. the page a new realm\'s administrator is shown on is drawn ' +
         'in the whole shell: the sidebar, and the gate banner every other ' +
         'page draws',
         JSON.stringify({ before: before, made: made,
                          secret: madeHtml.indexOf('class="secret"') >= 0,
                          start: madeHtml.slice(0, 160) }));


    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'cr-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  AG_ROOT: ROOT, AG_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Already gone, or never written; the check below says which.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  t.check(Array.isArray(findings) && findings.length > 0,
          'the child process wrote its findings',
          (result.stderr || '').slice(-600));
  (findings || []).forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'console runtime',
  describe: 'the static console\'s runtime, driven in node against the ' +
            'service: PKCE sign-in, its DPoP proofs and nonce retry, a page ' +
            'drawn in its frame, forms sent to their operations',
  run: run
};
