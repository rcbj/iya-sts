// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_not_sent.js
//
// ===========================================================================
// THE PORTAL SAYS THAT WHAT WAS PRESSED WAS NOT SENT (#3028), in process.
//
// An act the account API answers with `stepUp` sends the page's own window to
// a fresher or stronger sign-in, and nothing sends the act again. The real
// `PortalRuntime` presses a button, leaves, and a second one, on the same
// session storage, is the page that comes back:
//
//   A  an agent's approval, a sign-in request (CIBA), a GNAP grant and a
//      change that needs a recent sign-in: the page names the button, in the
//      page's own words, and sends nothing
//   B  once: the page asked again says nothing
//   C  a button the page no longer shows is not named, nor is a long one, and
//      a label is text, never markup
//   D  another person, another realm and another page are told nothing
//   E  a sign-in for another reason says nothing: one that was given up and
//      a later one, a step-up a link asked for, a page read again after an
//      act was done
//   F  a session that ended under an act, on either API, is said too
//   G  leaving with no window to ask in, and for a step-up: a tick is put
//      back only on the request it was made on, wherever that now is, and
//      otherwise the sentence says to check the page
//   H  a form that may ask in a window of its own: the page stays, the act
//      goes once more when the sign-in is done, and never when it was given
//      up or did not do; with no window it leaves, sends nothing, and the
//      words come back above the button that was pressed, with the focus
// ===========================================================================

const fs = require('fs');
const nodeCrypto = require('crypto');
const path = require('path');
const HttpStatus = require('../common/http_status');
const PortalRuntime = require('../portal/web_portal_runtime');
const messages = require('../common/web_messages');

const log = require('bunyan').createLogger({ name: 'portal_not_sent',
  level: process.env.LOG_LEVEL || 'info' });

const APPROVALS = '/portal/agent-approvals';
const REQUESTS = '/portal/ciba';

const words = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'common',
  'locales', 'browser', 'en.json'), 'utf8'));

function translator() {
  log.debug('Entering translator().');
  const flat = {};
  Object.keys(words).forEach(function (key) {
    flat['browser.' + key] = words[key];
  });
  log.debug('Leaving translator().');
  return messages.WebTranslator.fromData({ catalogs: { en: flat } });
}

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

function button(label) {
  log.debug('Entering button().');
  log.debug('Leaving button().');
  return { textContent: label, getAttribute: function () {
    return null;
  } };
}

function form(action, box, admin) {
  log.debug('Entering form().');
  // What is put above it is kept in `said`, and can have the focus.
  const out = { elements: box ? [box] : [], said: [], focused: 0,
    getAttribute: function (name) {
      return name === 'action' ? action : (name === 'data-admin' && admin) ||
        null;
    },
    insertAdjacentHTML: function (where, html) {
      out.said.push(where + ' ' + html);
      out.previousElementSibling = { focus: function () {
        out.focused += 1;
      }, scrollIntoView: function () {
        log.debug('Entering scrollIntoView(). Nothing scrolls here.');
      } };
    } };
  log.debug('Leaving form().');
  return out;
}

// A request that waits: a hidden id, and one box.
function request(id, ticked) {
  log.debug('Entering request().');
  const out = form(REQUESTS, { name: 'kind', type: 'checkbox', value: 'yes',
                               checked: !!ticked });
  out.elements.unshift({ name: 'id', type: 'hidden', value: id });
  log.debug('Leaving request().');
  return out;
}

// The portal on a page: `asked` is `{ page, query, subject, prefix, buttons,
// forms, answers }`, and `answers(method, path)` is what the API says.
function portal(store, asked) {
  log.debug('Entering portal().');
  const seen = { sent: [], left: [], said: [] };
  const main = { insertAdjacentHTML: function (where, html) {
    seen.said.push(html);
  } };
  const prefix = asked.prefix || '';
  const rt = new PortalRuntime({
    crypto: nodeCrypto.webcrypto,
    sessionStorage: store,
    now: function () {
      return 1000000;
    },
    formDataOf: function () {
      return new Map([['id', 'one']]);
    },
    location: { pathname: prefix + asked.page, search: asked.query || '',
      hash: asked.hash || '', origin: 'https://sts.example',
      href: 'https://sts.example' + prefix + asked.page,
      assign: function (to) {
        seen.left.push(to);
      } },
    document: {
      querySelector: function (css) {
        return css === '.main' ? main : null;
      },
      querySelectorAll: function (css) {
        return css === 'button' ? asked.buttons || []
          : (css === 'form' ? asked.forms || [] : []);
      } }
  });
  rt.prefix = prefix;
  rt.subject = asked.subject || 'sub-ann';
  rt.accessToken = 'held';
  rt.expiresAt = 1e12;
  rt.t = translator();
  rt.ensureFormTable = function () {
    rt.formTable = {};
    [APPROVALS, REQUESTS, '/portal/keys'].forEach(function (page) {
      rt.formTable['POST ' + page] = { access: 'person',
        path: page.replace('/portal/', '/account-api/') };
    });
    return Promise.resolve(true);
  };
  rt.authorizeUrl = function (state, verifier, extra) {
    seen.extra = extra || {};
    return Promise.resolve('https://sts.example/oauth2/authorize');
  };
  rt.sendOnce = function (method, target) {
    seen.sent.push(method + ' ' + new URL(target,
      'https://sts.example').pathname);
    const said = asked.answers(method, target);
    if (said.needsSignIn) {
      // A token that stopped being one: the runtime's own answer to that.
      rt.accessToken = '';
      return PortalRuntime.prototype.dispatch.call(rt, method, target);
    }
    return Promise.resolve({ status: said.status, headers: {
      get: function (name) {
        return name === 'WWW-Authenticate' ? said.challenge || null : null;
      } }, json: function () {
      return Promise.resolve(said.json);
    } });
  };
  rt.seen = seen;
  rt.forms = asked.forms || [];
  log.debug('Leaving portal().');
  return rt;
}

// The sentence on the page that came back, as a person reads it.
async function sentence(rt) {
  log.debug('Entering sentence().');
  await rt.restorePageState();
  log.debug('Leaving sentence().');
  return rt.seen.said.concat(...rt.forms.map(function (one) {
    return one.said.map(function (words) {
      return words.replace(/^beforebegin /, '');
    });
  })).join('|').replace(/<[^>]*>/g, '');
}

function named(label) {
  log.debug('Entering named().');
  log.debug('Leaving named().');
  return words.notSentAct.replace('{act}', label);
}

function stepUp(status, step) {
  log.debug('Entering stepUp().');
  log.debug('Leaving stepUp().');
  return function () {
    return { status: status, json: { ok: false, errors: ['Sign in again.'],
                                     stepUp: step } };
  };
}

// Presses a button on a page whose API answers so, and gives the storage.
async function press(page, label, answers, more) {
  log.debug('Entering press(). ' + label);
  const store = storage();
  const here = Object.assign({ page: page, answers: answers }, more);
  const rt = portal(store, here);
  if (here.stays) {
    // The page asked again while the window is on its way out.
    rt.route = function () {
      return Promise.resolve();
    };
  }
  await rt.submit((here.forms || [form(page)])[0], button(label));
  log.debug('Leaving press().');
  return { store: store, rt: rt };
}

async function checkActs(t) {
  log.debug('Entering checkActs().');
  const acts = [
    ['an agent\'s approval', APPROVALS, 'Approve', HttpStatus.FORBIDDEN,
      { acrValues: 'phr', prompt: 'login', maxAge: 300 }],
    ['a sign-in request (CIBA)', REQUESTS, 'Approve', HttpStatus.FORBIDDEN,
      { acrValues: 'mfa', prompt: 'login' }],
    ['a GNAP grant', REQUESTS, 'Allow access', HttpStatus.FORBIDDEN,
      { acrValues: 'phr', prompt: 'login' }],
    ['a change that needs a recent sign-in', '/portal/keys', 'Remove',
      HttpStatus.OK, { prompt: 'login', maxAge: 900 }]];
  for (const [what, page, label, status, step] of acts) {
    const left = await press(page, label, stepUp(status, step));
    t.check(left.rt.seen.left.length === 1 &&
            left.rt.seen.sent.length === 1 &&
            left.rt.seen.extra.acr_values === (step.acrValues || '') &&
            left.rt.seen.extra.prompt === 'login',
            'A. ' + what + ' is sent once and leaves to sign in',
            JSON.stringify(left.rt.seen));
    const back = portal(left.store, { page: page, buttons: [button('Other'),
      button('\n  ' + label + ' ')] });
    const said = await sentence(back);
    t.check(said === named(label) && back.seen.sent.length === 0 &&
            /class="err" role="status" id="not-sent"/
              .test(back.seen.said[0]),
            'A. ' + what + ': the page that comes back says it was not ' +
            'sent, and sends nothing', said);
    t.equal(await sentence(portal(left.store, { page: page,
                                          buttons: [button(label)] })), '',
            'B. ' + what + ': once');
  }
  log.debug('Leaving checkActs().');
}

async function checkNames(t) {
  log.debug('Entering checkNames().');
  const step = stepUp(HttpStatus.FORBIDDEN, { prompt: 'login' });
  let left = await press(APPROVALS, 'Approve', step);
  t.equal(await sentence(portal(left.store, { page: APPROVALS,
                                        buttons: [button('Refresh')] })),
          words.notSent, 'C. a button that is gone is not named');
  const long = 'x'.repeat(61);
  left = await press(APPROVALS, long, step);
  t.check(!JSON.stringify(left.store.held).includes(long) &&
          await sentence(portal(left.store, { page: APPROVALS,
            buttons: [button(long)] })) === words.notSent,
          'C. a long label is neither kept nor named');
  left = await press(APPROVALS, '<img src=x>', step);
  const back = portal(left.store, { page: APPROVALS,
                                    buttons: [button('<img src=x>')] });
  await sentence(back);
  t.check(back.seen.said.length === 1 && !/<img/.test(back.seen.said[0]) &&
          /&lt;img/.test(back.seen.said[0]), 'C. a label is text',
          back.seen.said[0]);
  log.debug('Leaving checkNames().');
}

async function checkOthers(t) {
  log.debug('Entering checkOthers().');
  const step = stepUp(HttpStatus.FORBIDDEN, { prompt: 'login' });
  const others = [['another person', { subject: 'sub-ben' }],
    ['another realm', { prefix: '/realm/other' }],
    ['another page', { page: '/portal/keys' }]];
  for (const [what, change] of others) {
    const left = await press(APPROVALS, 'Approve', step);
    const back = portal(left.store, Object.assign({ page: APPROVALS,
      buttons: [button('Approve')] }, change));
    t.equal(await sentence(back), '', 'D. ' + what + ' is told nothing');
  }
  log.debug('Leaving checkOthers().');
}

async function checkReasons(t) {
  log.debug('Entering checkReasons().');
  const step = stepUp(HttpStatus.FORBIDDEN, { prompt: 'login' });
  const again = { page: APPROVALS, buttons: [button('Approve')] };
  const left = await press(APPROVALS, 'Approve', step);
  // The person gave that sign-in up and opened the portal afresh.
  await portal(left.store, again).beginSignIn(APPROVALS);
  t.equal(await sentence(portal(left.store, again)), '',
          'E. a sign-in given up says nothing at the next one');

  const link = portal(storage(), { page: REQUESTS, query: '?gnapstepup=one',
    answers: stepUp(HttpStatus.OK, { prompt: 'login', acrValues: 'phr' }) });
  link.formTable = {};
  await link.route();
  t.check(link.seen.left.length === 1 &&
          await sentence(portal(link.env.sessionStorage, { page: REQUESTS,
            buttons: [button('Approve')] })) === '',
          'E. a step-up a link asked for lost no act',
          JSON.stringify(link.seen));

  const done = await press(APPROVALS, 'Approve', function (method) {
    return method === 'POST' ? { status: HttpStatus.OK, json: { ok: true } }
      : { needsSignIn: true };
  });
  t.check(done.rt.seen.left.length === 1 &&
          await sentence(portal(done.store, again)) === '',
          'E. an act that was done is not called unsent, where the page ' +
          'asked again met the end of the session',
          JSON.stringify(done.rt.seen));
  log.debug('Leaving checkReasons().');
}

async function checkEnded(t) {
  log.debug('Entering checkEnded().');
  const again = { page: APPROVALS, buttons: [button('Approve')] };
  const ended = await press(APPROVALS, 'Approve', function () {
    return { needsSignIn: true };
  });
  t.equal(await sentence(portal(ended.store, again)), named('Approve'),
          'F. a session that ended under an act is said');
  const store = storage();
  const rt = portal(store, again);
  rt.ownerAccess = function () {
    return Promise.resolve({ token: '', signIn: true });
  };
  await rt.submit(form('', null, '/admin-api/applications/update'),
                  button('Approve'));
  t.check(rt.seen.left.length === 1 &&
          await sentence(portal(store, again)) === named('Approve'),
          'F. and under an owner\'s act on the management API');
  log.debug('Leaving checkEnded().');
}

async function checkPermission(t) {
  log.debug('Entering checkPermission().');
  const refused = function () {
    return { status: HttpStatus.FORBIDDEN, json: { ok: false },
      challenge: 'DPoP error="insufficient_scope", scope="account:manage"' };
  };
  const plain = await press(APPROVALS, 'Approve', refused, { stays: true });
  t.check(plain.rt.seen.left.length === 1 &&
          await sentence(portal(plain.store, { page: APPROVALS,
            buttons: [button('Approve')], forms: [form(APPROVALS)] })) ===
            named('Approve'),
          'G. with no choice on the page, the act is said',
          JSON.stringify(plain.rt.seen));
  const paths = [['no window', refused],
    ['a step-up', stepUp(HttpStatus.FORBIDDEN, { prompt: 'login' })]];
  for (const [what, answers] of paths) {
    // Two requests wait, and the person ticked the second one's box.
    const left = await press(REQUESTS, 'Approve', answers, { stays: true,
      forms: [request('one', false), request('two', true)] });
    t.check(!/"(one|two)"/.test(JSON.stringify(left.store.held)),
            'G. ' + what + ': the ids of the requests are not stored');
    const held = Object.assign({}, left.store.held);
    const back = async function (forms) {
      const store = storage();
      Object.assign(store.held, held);
      const said = await sentence(portal(store, { page: REQUESTS,
        buttons: [button('Approve')], forms: forms }));
      return { said: said, ticks: forms.map(function (one) {
        return one.elements[1].checked;
      }).join() };
    };
    const same = await back([request('one'), request('two')]);
    t.check(same.said === words.stateRestored && same.ticks === 'false,true',
            'G. ' + what + ': the tick is put back on its own request',
            JSON.stringify(same));
    const moved = await back([request('two'), request('three')]);
    t.check(moved.said === words.stateRestored && moved.ticks === 'true,false',
            'G. ' + what + ': also where the list has moved',
            JSON.stringify(moved));
    const gone = await back([request('one'), request('three')]);
    t.check(gone.said === named('Approve') && gone.ticks === 'false,false',
            'G. ' + what + ': it stays off a request that took its place, ' +
            'and the sentence says to check the page', JSON.stringify(gone));
  }
  log.debug('Leaving checkPermission().');
}

// A request's form that may ask in a window.
function windowed(id) {
  log.debug('Entering windowed().');
  const out = request(id, false);
  const plain = out.getAttribute;
  out.getAttribute = function (name) {
    return name === 'data-step' ? 'window' : plain(name);
  };
  log.debug('Leaving windowed().');
  return out;
}

async function checkWindow(t) {
  log.debug('Entering checkWindow().');
  const step = { acrValues: 'phr', prompt: 'login', maxAge: 300 };
  // `ends` is how the sign-in ended, and `after` what the API says then.
  const one = async function (ends, after) {
    log.debug('Entering one().');
    let posts = 0;
    const rt = portal(storage(), { page: REQUESTS, answers: function () {
      posts += 1;
      return posts === 1 ? stepUp(HttpStatus.FORBIDDEN, step)() : after;
    } });
    const out = { rt: rt, asked: [], answer: null };
    rt.hasStepWindow = function () {
      return true;
    };
    rt.stepUp = function (resource, scopes, fresh, demand) {
      out.asked.push([scopes.join(), fresh, demand.acrValues]);
      return Promise.resolve(ends);
    };
    rt.answered = function (_path, answer) {
      out.answer = answer;
      return Promise.resolve();
    };
    await rt.submit(windowed('one'), button('Approve'));
    log.debug('Leaving one().');
    return out;
  };
  const good = await one(true, { status: HttpStatus.OK, json: { ok: true } });
  t.check(good.rt.seen.sent.length === 2 && good.rt.seen.left.length === 0 &&
          good.answer.json.ok === true &&
          JSON.stringify(good.asked) === '[["account:manage",true,"phr"]]',
          'H. one press: the sign-in in its window, then the approval',
          JSON.stringify([good.rt.seen, good.asked]));
  const given = await one(false, null);
  t.check(given.rt.seen.sent.length === 1 &&
          given.rt.seen.left.length === 0 &&
          given.answer.json.ok === false && !given.answer.json.stepUp,
          'H. given up: nothing is sent, and the page says it was refused',
          JSON.stringify([given.rt.seen, given.answer]));
  const weak = await one(true, stepUp(HttpStatus.FORBIDDEN, step)());
  t.check(weak.rt.seen.sent.length === 2 && weak.rt.seen.left.length === 0 &&
          weak.asked.length === 1 && !weak.answer.json.stepUp,
          'H. a sign-in that does not do is asked for once',
          JSON.stringify(weak.rt.seen));

  const left = await press(REQUESTS, 'Approve',
    stepUp(HttpStatus.FORBIDDEN, step),
    { forms: [windowed('two'), windowed('one')] });
  const forms = [windowed('one'), windowed('two')];
  const back = portal(left.store, { page: REQUESTS, forms: forms,
                                    buttons: [button('Approve')] });
  await back.restorePageState();
  t.check(left.rt.seen.left.length === 1 && left.rt.seen.sent.length === 1 &&
          back.seen.sent.length === 0 && back.seen.said.length === 0 &&
          forms[0].said.length === 0 && forms[1].said.length === 1 &&
          forms[1].said[0].indexOf('beforebegin ') === 0 &&
          forms[1].said[0].replace(/<[^>]*>/g, '').indexOf(
            named('Approve')) > 0 && forms[1].focused === 1,
          'H. with no window the page leaves, and the words are back on ' +
          'the request that was pressed, with the focus',
          JSON.stringify([left.rt.seen, forms[0].said, forms[1].said]));
  log.debug('Leaving checkWindow().');
}

async function run(t) {
  log.debug('Entering run().');
  await checkActs(t);
  await checkNames(t);
  await checkOthers(t);
  await checkReasons(t);
  await checkEnded(t);
  await checkPermission(t);
  await checkWindow(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'portal_not_sent',
  describe: 'The portal says once, to the same person, that the act a ' +
            'fresh or stronger sign-in interrupted was not sent',
  run: run
};
