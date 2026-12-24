// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: risk-vectors.js
//
// ---------------------------------------------------------------------------
// WHAT NODE'S RISK SCORING ANSWERS (#444). `crypto-vectors.js` writes what
// this builds to `risk-node.json`, and
// `rust/crates/sts-risk/tests/scoring_vectors.rs` holds Rust's to it:
//
//   * scores    histories of invented sign-ins and an attempt over each,
//               as counts, with the score, its factors and what was unknown;
//   * agents    what a User-Agent is read as, browser, system, device and
//               whether it names itself automated;
//   * factors   what `risk.signalFactors` is read as, usable or not;
//   * metrics   a window's counts, drawn and calibrated;
//   * met       the step-ups an authentication already meets.
//
// Everything is made here from a seed, so a run says the same as the last
// one. Nothing of a provider's dataset is in it.
// ---------------------------------------------------------------------------

const path = require('path');

const log = require('bunyan').createLogger({ name: 'risk-vectors',
  level: process.env.STS_LOG_LEVEL || 'info' });

/** Numbers that are the same in every run. */
class Dice {
  constructor(seed) {
    this.state = seed >>> 0;
  }

  // A hot path (every number of every row): no Entering/Leaving pair, which
  // would drown the log.
  roll(below) {
    this.state = (Math.imul(this.state, 1664525) + 1013904223) >>> 0;
    return Math.floor((this.state / 4294967296) * below);
  }

  // A hot path, as `roll()`.
  of(list) {
    return list[this.roll(list.length)];
  }
}

const IPS = ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24',
             '2001:db8:1::/48', '2001:db8:2::/48', ''];
const ASNS = ['64500', '64501', '64502', '64503', ''];
const COUNTRIES = ['AA', 'BB', 'CC', ''];
const FIRSTS = ['f1', 'f2', 'f3', 'f4', 'f5', 'f6'];
const BROWSERS = ['Chrome 140', 'Chrome 141', 'Firefox 143', 'Safari 18', ''];
const SYSTEMS = ['Windows 10', 'macOS Sequoia', 'Linux', ''];
const DEVICES = ['desktop', 'mobile', 'tablet', ''];

const SYSTEM_TEXTS = [
  'Windows NT 10.0; Win64; x64', 'Windows NT 6.1; WOW64', 'Windows NT 6.3',
  'Windows NT 5.1', 'Macintosh; Intel Mac OS X 10_15_7',
  'Macintosh; Intel Mac OS X 15_1', 'Macintosh; Intel Mac OS X 10.9',
  'X11; Linux x86_64', 'X11; Ubuntu; Linux x86_64; rv:143.0',
  'X11; CrOS x86_64 14541.0.0', 'Linux; Android 14; Pixel 8',
  'Linux; Android 10; K', 'Linux; Android 4.4.2; Nexus 7',
  'Linux; Android 13; SM-X200', 'Linux; Android 9; AFTMM',
  'iPhone; CPU iPhone OS 18_1 like Mac OS X',
  'iPad; CPU OS 17_4 like Mac OS X', 'iPod touch; CPU iPhone OS 12_5 like Mac',
  'PlayStation 4 11.00', 'Tizen 6.0; SMART-TV; Linux',
  'Web0S; Linux/SmartTV', 'BB10; Touch', 'Windows Phone 10.0; Android 6.0.1'
];
const BROWSER_TEXTS = [
  'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
  'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile ' +
    'Safari/537.36',
  'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 ' +
    'Edg/140.0.0.0',
  'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36 ' +
    'OPR/123.0.0.0',
  'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 ' +
    'Vivaldi/7.0',
  'AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 ' +
    'Chrome/125.0.0.0 Mobile Safari/537.36',
  'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 YaBrowser/24.10 ' +
    'Safari/537.36',
  'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
  'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 ' +
    'Safari/604.1',
  'AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/141.0 Mobile/15E148 ' +
    'Safari/604.1',
  'AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/143.0 Mobile/15E148 ' +
    'Safari/605.1.15',
  'AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/300.0 Mobile/15E148 ' +
    'Safari/604.1',
  'Gecko/20100101 Firefox/143.0', 'Gecko/143.0 Firefox/143.0',
  'Gecko/20100101 Firefox/128.0 SeaMonkey/2.53', 'Trident/7.0; rv:11.0',
  'like Gecko', 'Presto/2.12.388 Version/12.18',
  'AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 ' +
    'Safari/537.36',
  'AppleWebKit/537.36 (KHTML, like Gecko) Electron/30.0 Chrome/124.0 ' +
    'Safari/537.36',
  'AppleWebKit/537.36 (KHTML, like Gecko) UCBrowser/13.4 Mobile',
  'MicroMessenger/8.0.50', 'QQBrowser/12.0', 'Epiphany/605.1.15'
];
const OTHER_AGENTS = [
  'curl/8.5.0', 'Wget/1.21', 'node', 'undici', 'python-requests/2.32',
  'Go-http-client/2.0', 'okhttp/4.12.0', 'PostmanRuntime/7.42',
  'Java/21.0.1', 'Apache-HttpClient/4.5', 'axios/1.7', 'libwww-perl/6.7',
  'Mozilla/5.0', 'Mozilla/5.0 ()', 'Mozilla/4.0 (compatible; MSIE 8.0; ' +
    'Windows NT 6.1; Trident/4.0)',
  'Opera/9.80 (Windows NT 6.1; U; en) Presto/2.12.388 Version/12.18',
  'Mozilla/5.0 (compatible; an-invented-bot/1.0; +https://bot.example)',
  'Mozilla/5.0 (compatible; Spider)', 'a crawler of nothing', 'x', ' ',
  'Chrome', 'Firefox/', 'Safari/604.1', 'Version/', 'ümlaut/1.0 Firefox/9',
  'Mozilla/5.0 (Linux; Android) Chrome/', 'cubot x19 Android',
  'Dalvik/2.1.0 (Linux; U; Android 14)', 'com.example.app/1.0 (iPhone)'
];

/** The User-Agents asked about. */
function agentTexts(dice, isbot) {
  log.debug("Entering agentTexts().");
  const out = new Set(OTHER_AGENTS);
  SYSTEM_TEXTS.forEach(function (system) {
    BROWSER_TEXTS.forEach(function (browser) {
      out.add('Mozilla/5.0 (' + system + ') ' + browser);
    });
  });
  // The words the list of automated clients looks for, as text, alone and
  // inside an ordinary browser's.
  (isbot.list || []).forEach(function (pattern) {
    const word = String(pattern).replace(/\(\?[!<=:]+[^)]*\)/g, '')
      .replace(/\\[bdsw]/g, '1').replace(/[\\^$?*+()[\]{}|]/g, '');
    out.add(word);
    out.add('Mozilla/5.0 (X11; Linux x86_64) ' + word + ' Chrome/141.0');
  });
  // Cut short and joined where nobody would.
  const whole = Array.from(out);
  for (let i = 0; i < 600; i++) {
    const one = dice.of(whole);
    const other = dice.of(whole);
    out.add(one.slice(0, dice.roll(one.length + 1)) +
            (dice.roll(2) ? other.slice(dice.roll(other.length + 1)) : ''));
  }
  log.debug("Leaving agentTexts(). " + out.size);
  return Array.from(out);
}

/** A history as the counts an engine reads of a store, for one attempt. */
function countsOf(model, history, attempt) {
  log.debug("Entering countsOf().");
  const out = { n: history.n, users: history.users, counts: {}, distinct: {},
                within: {} };
  model.FEATURES.forEach(function (feature) {
    const first = feature.levels[0][0];
    feature.levels.forEach(function (pair, i) {
      out.counts[pair[0]] = history.count(pair[0], attempt[pair[0]]);
      if (i > 0) {
        out.distinct[pair[0]] = history.distinct(pair[0]);
        out.within[pair[0]] = history.distinctWithin(first, attempt[first],
                                                     pair[0]);
      }
    });
  });
  log.debug("Leaving countsOf().");
  return out;
}

function scores(model, dice) {
  log.debug("Entering scores().");
  const signIn = function (among) {
    // An address has one network and country, most of the time.
    const at = dice.roll(among);
    const near = dice.roll(8) > 0;
    return { who: 'p' + dice.roll(6), ip: IPS[at % IPS.length],
             asn: near ? ASNS[at % ASNS.length] : dice.of(ASNS),
             country: near ? COUNTRIES[at % COUNTRIES.length]
               : dice.of(COUNTRIES),
             ua: dice.of(FIRSTS), browser: dice.of(BROWSERS),
             os: dice.of(SYSTEMS), device: dice.of(DEVICES) };
  };
  const out = [];
  for (let i = 0; i < 1500; i++) {
    const rows = [];
    const many = dice.of([0, 1, 2, 5, 20, 90]);
    const among = 1 + dice.roll(6);
    for (let k = 0; k < many; k++) {
      rows.push(signIn(among));
    }
    const attempt = signIn(6);
    const who = attempt.who;
    delete attempt.who;
    const of = function (row) {
      return row.who;
    };
    const user = model.historyOf(rows.filter(function (row) {
      return row.who === who;
    }), of);
    const all = model.historyOf(rows, of);
    out.push({ attempt: attempt, user: countsOf(model, user, attempt),
               population: countsOf(model, all, attempt),
               scored: model.score(attempt, user, all) });
  }
  log.debug("Leaving scores().");
  return out;
}

function factorLists(signals) {
  log.debug("Entering factorLists().");
  const first = signals[0];
  log.debug("Leaving factorLists().");
  return [[], [''], [first + '=3'], [' ' + first + ' = 0.5 '],
          [first + '=0'], [first + '=-1'], [first + '=x'], [first + '='],
          [first], ['=4'], ['nothing-known=2'], [first + '=1e1'],
          [first + '=0x10'], [first + '=Infinity'], [first + '=2=3'],
          [first + '=2', first + '=7'], ['federation:partner-1=2.5'],
          ['federation:=2'], ['federation:a b=2'], ['federation:a.b_c=0'],
          ['federation:a.b_c= 4 '], signals.map(function (id, i) {
            return id + '=' + (i + 1) / 4;
          })];
}

function windows(store, signals, dice) {
  log.debug("Entering windows().");
  const out = [];
  for (let i = 0; i < 60; i++) {
    const many = dice.of([0, 30, 400, 5000]);
    const groups = [];
    const add = function (k, v) {
      const n = dice.roll(many + 1);
      if (n) {
        groups.push({ k: k, v: v, n: n });
      }
    };
    ['LOW', 'MEDIUM', 'HIGH', 'UNSCORED', ''].forEach(function (level) {
      add('level', level);
    });
    ['confirmed', 'denied'].forEach(function (said) {
      add('feedback', said);
    });
    add('door', 'a door');
    add('country', 'AA');
    add('band', '1-2');
    signals.forEach(function (id) {
      add('signal', id);
      ['LOW', 'HIGH'].forEach(function (level) {
        add('signal-level', id + '\u0001' + level);
      });
      ['confirmed', 'denied'].forEach(function (said) {
        if (dice.roll(3)) {
          add('signal-feedback', id + '\u0001' + said);
        }
      });
    });
    const series = [];
    for (let k = 0; k < dice.roll(5); k++) {
      series.push({ bucket: 3600000 * dice.roll(4),
                    level: dice.of(['LOW', 'HIGH', '']),
                    n: 1 + dice.roll(40) });
    }
    // The shares asked for, as `metrics()` turns them into fractions.
    const targets = dice.of([{ medium: 0.05, high: 0.01 },
                             { medium: 0.1, high: 0.02 },
                             { medium: 0, high: 0.5 }]);
    const quantiles = {};
    [1 - targets.medium, 1 - targets.high].forEach(function (f) {
      if (f > 0 && f <= 1) {
        quantiles[String(f)] = many ? (1 + dice.roll(4000)) / 128 : null;
      }
    });
    const total = many ? dice.roll(many * 2) : 0;
    const grouped = {
      totals: { total: total, subjects: dice.roll(many + 1),
                bots: dice.roll(many + 1), meanScore: dice.roll(900) / 64,
                maxScore: dice.roll(9000) / 64 },
      groups: groups, series: series, quantiles: quantiles };
    out.push({ grouped: grouped, targets: targets,
               thresholds: { medium: dice.of([2, 4.5]),
                             high: dice.of([10, 25]) },
               factors: dice.of(factorLists(signals)) });
  }
  log.debug("Leaving windows().");
  return out;
}

/**
 * Builds the vector set.
 *
 * @param {string} ROOT - the repository root
 * @returns {object} what the header lists
 */
function build(ROOT) {
  log.debug("Entering build().");
  const model = require(path.join(ROOT, 'risk/risk_model'));
  const risk = require(path.join(ROOT, 'risk/risk_engine'));
  const RiskStore = require(path.join(ROOT, 'risk/risk_store')).RiskStore;
  const isbot = require('isbot');
  const engineOf = function (list) {
    const deps = Object.assign({}, risk.RiskEngine.defaultDeps(), {
      config: { value: function () {
        return list;
      } } });
    return new risk.RiskEngine(deps);
  };
  const signals = Object.keys(risk.RiskEngine.SIGNALS);
  const dice = new Dice(444);
  const metrics = windows(RiskStore, signals, dice).map(function (one) {
    const counted = RiskStore.metricsOf(one.grouped);
    const factors = engineOf(one.factors).factors();
    return Object.assign(one, { counted: counted,
      calibration: risk.RiskEngine.calibrate(counted, one.thresholds,
                                             one.targets, factors) });
  });
  const met = [];
  [[], ['pwd'], ['hwk'], ['pwd', 'otp'], ['pwd', 'hwk']].forEach(
    function (amr) {
      ['', '1', 'mfa', 'phr'].forEach(function (acr) {
        [[], ['password'], ['email-code'], ['password', 'email-link'],
         ['totp']].forEach(function (kinds) {
          met.push({ amr: amr, acr: acr, kinds: kinds,
                     met: risk.RiskEngine.satisfiedBy(amr, acr, kinds) });
        });
      });
    });
  const out = {
    scores: scores(model, dice),
    agents: agentTexts(dice, isbot).map(function (text) {
      return { text: text, device: risk.RiskEngine.deviceOf(text) };
    }),
    factors: factorLists(signals).map(function (list) {
      const read = engineOf(list).factors();
      return { list: list, factors: read.factors, invalid: read.invalid,
               relationships: read.relationships };
    }),
    metrics: metrics, met: met
  };
  log.debug("Leaving build().");
  return out;
}

module.exports = { build: build };
