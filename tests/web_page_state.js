// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_page_state.js
//
// ===========================================================================
// A CHOICE GOES BACK ONLY INTO ITS OWN FORM, AND EVERY SURFACE SAYS WHAT WAS
// NOT SENT (#3028), in process.
//
//   A  `WebPageState`: a form is the one kept when its address, its marks and
//      every field it was drawn with are the same; one of a pair that cannot
//      be told apart, and one drawn with a secret, get nothing back
//   B  what is stored: only what the person changed, and no value
//   C  the console and
//   D  the reports application: an act interrupted on a page with nothing to
//      put back is said once, with its button's words; a read, an act that
//      was done, another person and a later sign-in say nothing. A report
//      definition that was saved and not shared is said to be both
//
// The portal's rows are `portal_not_sent.js`'s.
// ===========================================================================

const fs = require('fs');
const nodeCrypto = require('crypto');
const path = require('path');
const HttpStatus = require('../common/http_status');
const WebPageState = require('../common/web_page_state');
const ConsoleRuntime = require('../admin-ui/web_runtime');
const ReportRuntime = require('../report/web_report_pages');
const messages = require('../common/web_messages');

const log = require('bunyan').createLogger({ name: 'web_page_state',
  level: process.env.LOG_LEVEL || 'info' });

const ORIGIN = 'https://sts.example';
const KEY = 'page-state-test';
const FACTS = { prefix: '', path: '/x', subject: 'sub-ann' };

const words = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'common',
  'locales', 'browser', 'en.json'), 'utf8'));

function storage() {
  log.debug('Entering storage().');
  const held = {};
  log.debug('Leaving storage().');
  return { held: held,
    getItem: function (k) {
      return k in held ? held[k] : null;
    },
    setItem: function (k, v) {
      held[k] = String(v);
    },
    removeItem: function (k) {
      delete held[k];
    } };
}

function field(name, type, value, more) {
  log.debug('Entering field().');
  log.debug('Leaving field().');
  return Object.assign({ name: name, type: type, value: value,
    defaultValue: value, checked: false, defaultChecked: false,
    getAttribute: function () {
      return null;
    } }, more);
}

function list(name, chosen) {
  log.debug('Entering list().');
  log.debug('Leaving list().');
  return field(name, 'select-one', '', { options: ['a', 'b'].map(
    function (value, i) {
      return { value: value, selected: i === chosen, defaultSelected: false };
    }) });
}

function form(marks, elements) {
  log.debug('Entering form().');
  log.debug('Leaving form().');
  return { elements: elements, getAttribute: function (name) {
    return name in marks ? marks[name] : null;
  } };
}

// One request's form; `more` changes a field of it.
function request(more) {
  log.debug('Entering request().');
  const is = Object.assign({ action: '/act', id: 'one', note: 'drawn',
    box: 'yes', token: 'first', extra: [], ticked: false, chosen: 0 }, more);
  log.debug('Leaving request().');
  return form({ action: is.action, 'data-id': is.mark }, [
    field('csrf_token', 'hidden', is.token),
    field('id', 'hidden', is.id),
    field('note', 'text', is.typed || is.note, { defaultValue: is.note }),
    field('again', 'checkbox', is.box, { checked: is.ticked }),
    list('limits', is.chosen)].concat(is.extra));
}

function browser(store, forms, buttons) {
  log.debug('Entering browser().');
  log.debug('Leaving browser().');
  return { crypto: nodeCrypto.webcrypto, sessionStorage: store,
    now: function () {
      return 1000000;
    },
    document: { querySelectorAll: function (css) {
      return css === 'form' ? forms : (css === 'button' ? buttons || [] : []);
    } } };
}

// Keeps `before`, draws `after`, and says what came back in each form.
async function across(before, after) {
  log.debug('Entering across().');
  const store = storage();
  await WebPageState.save(browser(store, before), KEY, FACTS);
  const kept = store.held[KEY];
  const done = await WebPageState.take(browser(store, after), KEY, FACTS);
  log.debug('Leaving across().');
  return { kept: kept, state: done.state, back: after.map(function (one) {
    return (one.elements[3].checked ? 'on' : 'off') +
      (one.elements[4].options[1].selected ? '+b' : '');
  }).join() };
}

async function checkIdentity(t) {
  log.debug('Entering checkIdentity().');
  const made = { ticked: true, chosen: 1, typed: 'what a person typed' };
  const same = await across([request(made)], [request({ token: 'second' })]);
  t.check(same.state === 'restored' && same.back === 'on+b',
          'A. the same form, with the page\'s new csrf_token, gets its tick ' +
          'and its list back', JSON.stringify(same));
  t.check(same.kept.indexOf('what a person typed') < 0 &&
          !/"(one|drawn|yes|first|a|b|again|limits)"/.test(same.kept),
          'B. no value and no name is stored', same.kept);
  const others = [['hidden id', { id: 'two' }], ['address', { action: '/b' }],
    ['mark', { mark: 'two' }], ['text it is drawn with', { note: 'other' }],
    ['box', { box: 'no' }],
    ['number of fields', { extra: [field('more', 'text', '')] }]];
  for (const [what, change] of others) {
    const other = await across([request(made)], [request(change)]);
    t.check(other.state === 'unplaced' && other.back === 'off',
            'A. a form with another ' + what + ' gets nothing',
            JSON.stringify(other));
  }
  const pair = await across([request(made), request()],
                            [request(), request()]);
  t.check(pair.state === 'unplaced' && pair.back === 'off,off',
          'A. nor does either of two forms that are the same',
          JSON.stringify(pair));
  const left = await across([request(made), request()], [request()]);
  t.check(left.state === 'unplaced' && left.back === 'off',
          'A. nor does the one of them that is left', JSON.stringify(left));
  const secret = { extra: [field('client_secret', 'hidden', 'hush')] };
  const hidden = await across([request(Object.assign({}, made, secret))],
                              [request(secret)]);
  t.check(hidden.state === 'unplaced' && hidden.back === 'off',
          'A. nor does a form drawn with a secret', JSON.stringify(hidden));
  const idle = await across([request()], [request()]);
  t.check(idle.state === 'none' && JSON.parse(idle.kept).forms.length === 0,
          'B. a page nobody changed keeps no choice and says nothing',
          JSON.stringify(idle));
  t.check(WebPageState.keyOf({ state: 'unplaced' }) ===
            'browser.stateNotRestored' &&
          /check the page/.test(words.stateNotRestored) &&
          /check the page/.test(words.notSent) &&
          /check the page/.test(words.notSentAct),
          'A. every sentence for a choice left off says to check the page');
  log.debug('Leaving checkIdentity().');
}

function button(label, more) {
  log.debug('Entering button().');
  log.debug('Leaving button().');
  return Object.assign({ textContent: label, getAttribute: function () {
    return null;
  } }, more);
}

function translator() {
  log.debug('Entering translator().');
  const flat = {};
  Object.keys(words).forEach(function (key) {
    flat['browser.' + key] = words[key];
  });
  log.debug('Leaving translator().');
  return messages.WebTranslator.fromData({ catalogs: { en: flat } });
}

// A surface's runtime on a page, in a browser with no `window.open`. `api`
// answers a method: a status, 'signin' or 'scope'.
function surface(Runtime, page, store, api, subject) {
  log.debug('Entering surface().');
  const seen = { left: [], sent: [], said: [] };
  const main = { insertAdjacentHTML: function (where, html) {
    seen.said.push(html);
  }, querySelector: function () {
    return null;
  } };
  const env = Object.assign(browser(store, [], [button('Send it')]), {
    formDataOf: function () {
      return new FormData();
    },
    window: {},
    history: { pushState: function () {
      return undefined;
    } },
    location: { pathname: page, search: '', hash: '', origin: ORIGIN,
      href: ORIGIN + page, assign: function (to) {
        seen.left.push(to);
      } } });
  env.document.querySelector = function (css) {
    return css === '.main' ? main : null;
  };
  env.document.getElementById = function (id) {
    return id === 'report' ? main : null;
  };
  const rt = new Runtime(env);
  rt.subject = subject || 'sub-ann';
  rt.accessToken = 'held';
  rt.expiresAt = 1e12;
  rt.view = { page: { path: page }, json: {}, query: {} };
  rt.t = translator();
  rt.authorizeUrl = function () {
    return Promise.resolve(ORIGIN + '/oauth2/authorize');
  };
  rt.sendOnce = function (method, target) {
    seen.sent.push(method);
    const said = api(method);
    if (said === 'signin') {
      rt.accessToken = '';
      return Runtime.prototype.dispatch.call(rt, method, target);
    }
    return Promise.resolve({ status: said === 'scope' ? HttpStatus.FORBIDDEN
      : said, headers: { get: function (name) {
        return said === 'scope' && name === 'WWW-Authenticate'
          ? 'DPoP error="insufficient_scope", scope="' +
            (Runtime === ConsoleRuntime ? 'admin:write' : 'report:use') + '"'
          : 'application/json';
      } }, json: function () {
        return Promise.resolve({ ok: true });
      } });
  };
  rt.seen = seen;
  log.debug('Leaving surface().');
  return rt;
}

// What the page that comes back says.
async function comesBack(Runtime, page, store, subject) {
  log.debug('Entering comesBack().');
  const rt = surface(Runtime, page, store, function () {
    return HttpStatus.OK;
  }, subject);
  await rt.restorePageState();
  log.debug('Leaving comesBack().');
  return { sent: rt.seen.sent.length, said: rt.seen.said.join('|')
    .replace(/<button.*?<\/button>/g, '').replace(/<[^>]*>/g, '') };
}

// The two surfaces: how a button is pressed there, act and read after it.
const SURFACES = [
  { letter: 'C', what: 'the console', Runtime: ConsoleRuntime,
    page: '/admin/applications', press: async function (rt) {
      // The operation a form posts to is the page's own business.
      let settled = null;
      rt.submit = function () {
        settled = rt.send('POST', ORIGIN + '/admin-api/applications')
          .then(function (res) {
            return res ? rt.send('GET', ORIGIN + '/admin-api/applications')
              : null;
          });
        return settled;
      };
      rt.onSubmit({ target: form({ method: 'post',
        action: '/admin/applications' }, []), submitter: button('Send it'),
      preventDefault: function () {
        return undefined;
      } });
      await settled;
    } },
  { letter: 'D', what: 'the reports application', Runtime: ReportRuntime,
    page: '/report/definitions/one', press: async function (rt) {
      const calls = [];
      const call = rt.call;
      rt.call = function (method, target, body) {
        const out = call.call(rt, method, target, body);
        calls.push(out);
        return out;
      };
      rt.i18n = { onSubmit: function () {
        return false;
      } };
      rt.showRun = function (answer) {
        if (answer) {
          rt.call('GET', '/report-api/jobs');
        }
      };
      const sent = form({ 'data-form': 'run', 'data-id': 'one' }, []);
      rt.onSubmit({ target: sent, submitter: button('Send it'),
        preventDefault: function () {
          return undefined;
        } });
      for (let i = 0; i < calls.length; i++) {
        await calls[i];
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
      }
    } }];

// A read that meets the end of the session while a save is under way.
async function readMeanwhile(t) {
  log.debug('Entering readMeanwhile().');
  const store = storage();
  const page = '/report/definitions/one';
  let written = null;
  const rt = surface(ReportRuntime, page, store, function (method) {
    return method === 'GET' ? 'signin' : HttpStatus.OK;
  });
  const send = rt.sendOnce;
  rt.sendOnce = function (method, target) {
    return method === 'GET' ? send(method, target)
      : new Promise(function (resolve) {
        written = resolve;
      }).then(function () {
        return send(method, target);
      });
  };
  rt.pressed = 'Send it';
  const save = rt.call('POST', '/report-api/definitions', {});
  await rt.call('GET', '/report-api/groups');
  const back = await comesBack(ReportRuntime, page, store);
  t.equal(back.said, words.notSentAct.replace('{act}', 'Send it'),
          'D. the reports application: an act is unsent while it waits, ' +
          'whatever the page reads meanwhile');
  written();
  await save;
  t.equal(rt.unsent, false, 'D. and is not once it is answered');
  log.debug('Leaving readMeanwhile().');
}

async function checkSurface(t, one) {
  log.debug('Entering checkSurface(). ' + one.what);
  const act = async function (api) {
    const store = storage();
    const rt = surface(one.Runtime, one.page, store, api);
    await one.press(rt);
    return { store: store, seen: rt.seen };
  };
  const said = words.notSentAct.replace('{act}', 'Send it');
  const ends = [['a session that ended', 'signin'],
                ['permission asked for with no window', 'scope']];
  for (const [what, answer] of ends) {
    const left = await act(function (method) {
      return method === 'POST' ? answer : HttpStatus.OK;
    });
    const back = await comesBack(one.Runtime, one.page, left.store);
    t.check(left.seen.left.length === 1 &&
            left.seen.sent.join().split('POST').length === 2 &&
            back.said === said && back.sent === 0,
            one.letter + '. ' + one.what + ', ' + what + ': the act is said ' +
            'to be unsent, and is not sent',
            JSON.stringify({ seen: left.seen, back: back }));
    t.equal((await comesBack(one.Runtime, one.page, left.store)).said, '',
            one.letter + '. ' + one.what + ', ' + what + ': once');
  }
  const ended = function () {
    return 'signin';
  };
  let left = await act(ended);
  const ben = await comesBack(one.Runtime, one.page, left.store, 'sub-ben');
  t.equal(ben.said, '',
          one.letter + '. ' + one.what + ': another person is told nothing');
  left = await act(ended);
  await surface(one.Runtime, one.page, left.store, ended)
    .beginSignIn(one.page);
  t.equal((await comesBack(one.Runtime, one.page, left.store)).said, '',
          one.letter + '. ' + one.what + ': nor is anybody at a later ' +
          'sign-in for another reason');
  left = await act(function (method) {
    return method === 'POST' ? HttpStatus.OK : 'signin';
  });
  t.check(left.seen.sent.join() === 'POST,GET' &&
          left.seen.left.length === 1 &&
          (await comesBack(one.Runtime, one.page, left.store)).said === '',
          one.letter + '. ' + one.what + ': an act that was done is not ' +
          'called unsent when the read after it meets the end of the session',
          JSON.stringify(left.seen));
  log.debug('Leaving checkSurface().');
}

// A definition is saved by one request and shared by a second one.
async function checkShare(t) {
  log.debug('Entering checkShare().');
  const save = async function (store, second) {
    let posts = 0;
    const rt = surface(ReportRuntime, '/report/definitions/one', store,
      function (method) {
        posts += method === 'POST' ? 1 : 0;
        return method === 'POST' && posts === 2 ? second : HttpStatus.OK;
      });
    const flat = JSON.parse(fs.readFileSync(path.join(__dirname, '..',
      'common', 'locales', 'report', 'en.json'), 'utf8'));
    Object.keys(flat).forEach(function (key) {
      flat['report.' + key] = flat[key];
    });
    Object.keys(words).forEach(function (key) {
      flat['browser.' + key] = words[key];
    });
    rt.t = messages.WebTranslator.fromData({ catalogs: { en: flat } });
    const answer = rt.sendOnce;
    rt.sendOnce = async function (method, target) {
      const res = await answer(method, target);
      return res && res.json ? Object.assign({}, res, { json: function () {
        return Promise.resolve(res.status === HttpStatus.OK
          ? { definition: { id: 'one' } }
          : { error_description: 'No such group.' });
      } }) : res;
    };
    rt.i18n = { onSubmit: function () {
      return false;
    } };
    rt.route = function () {
      return Promise.resolve();
    };
    const sent = form({ 'data-form': 'definition', 'data-id': 'one' }, []);
    sent.elements.name = { value: 'People' };
    sent.elements.enabled = { checked: false };
    sent.elements.notify = { checked: false };
    sent.querySelectorAll = function () {
      return [];
    };
    sent.querySelector = function () {
      return null;
    };
    const page = { posts: function () {
      return posts;
    }, rt: rt };
    if (second) {
      rt.onSubmit({ target: sent, submitter: button('Save'),
        preventDefault: function () {
          return undefined;
        } });
      const end = Date.now() + 10000;
      while (!rt.seen.left.length && !rt.seen.said.length &&
             Date.now() < end) {
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
      }
    }
    return page;
  };
  const plain = function (rt) {
    return rt.seen.said.join('|').replace(/<button.*?<\/button>/g, '')
      .replace(/<[^>]*>/g, '');
  };
  for (const second of ['signin', 'scope']) {
    const store = storage();
    const left = await save(store, second);
    const back = (await save(store)).rt;
    await back.restorePageState();
    t.check(left.posts() === 2 && left.rt.seen.left.length === 1 &&
            /^The definition was saved, but the groups/.test(plain(back)) &&
            !/nothing was sent/.test(plain(back)),
            'D. a definition that was saved is said to be, where its ' +
            'sharing was interrupted (' + second + ')', plain(back));
  }
  const refused = await save(storage(), HttpStatus.BAD_REQUEST);
  t.check(/^The definition was saved, but .*No such group\.$/
    .test(plain(refused.rt)),
          'D. and where its sharing was refused', plain(refused.rt));
  log.debug('Leaving checkShare().');
}

async function run(t) {
  log.debug('Entering run().');
  await checkIdentity(t);
  for (const one of SURFACES) {
    await checkSurface(t, one);
  }
  await readMeanwhile(t);
  await checkShare(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'web_page_state',
  describe: 'A choice is put back only into the form it was made in, and ' +
            'the console and the reports application say once that an act ' +
            'was not sent',
  run: run
};
