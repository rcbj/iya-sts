// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/ssf-raised-vectors.js
//
// ---------------------------------------------------------------------------
// WHICH ACT RAISES WHICH EVENT TO WHOM, AS NODE DECIDES IT (#444, phase 9,
// the `ssf` slice), for `ssf-vectors.js`:
//
//   scoped      `ssf/application_sessions.ts`: whether an application's
//               stream is about a subject, over worlds of live and ended
//               sessions and grants;
//   account     `ssf/account_signals.ts`: what every act raises, and the
//               mail that goes with it;
//   service     `ssf/service_signals.ts`: a key rotated, and certificate
//               authorities replaced and revoked over a made hierarchy.
//
// Each class is built with a world of its own through its constructor. A
// builder is a tool and logs nothing.
// ---------------------------------------------------------------------------

function plain(value) {
  return value === undefined ? null : JSON.parse(JSON.stringify(value));
}

// ---- who an application's stream is about ---------------------------------

const ALICE = 'urn:uuid:00000000-0000-4000-8000-00000000000a';
const BOB = 'urn:uuid:00000000-0000-4000-8000-00000000000b';
const PEOPLE = { alice: ALICE, bob: BOB };
const APPS = {
  'rp-1': { identifier: 'rp-1', names: ['rp-1', 'https://rp1.example'],
            kinds: ['oidc'] },
  'rp-1-receiver': { identifier: 'rp-1', names: [], kinds: [] },
  gnap: { identifier: 'gnap', names: ['gnap'], kinds: ['gnap-client'] },
  rs: { identifier: 'rs', names: [], kinds: ['gnap-resource-server'] },
  bare: { identifier: '', names: [], kinds: [] }
};
const PARTIES = [{}, { oidcClients: { 'rp-1': {} } },
  { oidcClients: { other: {}, 'rp-1': {} },
    saml2ServiceProviders: { 'https://sp.example': 1 } },
  { saml11RelyingParties: { 'https://x.example': {
    providerId: 'https://rp1.example' }, y: null } },
  { wsfedRealms: { gnap: 1 }, oidcClients: 'x' },
  { saml2ServiceProviders: { 'https://rp1.example': 1, bare: 1 } },
  { oidcClients: { other: 1 } }];

function scopeSubjects() {
  const iss = function (sub) {
    return { format: 'iss_sub', iss: 'x', sub: sub };
  };
  const complex = function (user, id, format) {
    return { format: 'complex', user: user,
             session: { format: format || 'opaque', id: id } };
  };
  return [iss(ALICE), iss(ALICE), iss(BOB), iss('alice'), iss(''),
    iss('urn:uuid:gone'), { format: 'email', email: 'alice@example.com' },
    { format: 'email', email: 'x@example.com' }, { format: 'email' },
    { format: 'phone_number', phone_number: 'bob' },
    { format: 'account', uri: 'acct:alice' }, { format: 'opaque', id: 'a' },
    { format: 'aliases', identifiers: [{ format: 'opaque', id: 'x' },
                                       iss(''), iss(ALICE)] },
    { format: 'aliases', identifiers: [iss('')] }, { format: 'aliases' },
    { subject_type: 'iss_sub', sub: BOB }, null, 'x', {},
    complex(iss(ALICE), 's0'), complex(iss(BOB), 's1'),
    complex(iss(''), 's2'), complex(iss(ALICE), 'gone', 'iss_sub'),
    complex(iss(ALICE), 'gnap-grant:g1'), complex(iss(''), 'gnap-grant:g1'),
    complex(iss(''), 'gnap-token:t1'), complex(iss(''), 'gnap-token:t2'),
    complex(iss(''), 'gnap-grant:'), complex(iss(''), ''),
    { format: 'complex', session: { format: 'opaque', id: 's0' } },
    { format: 'complex', user: 'x' }];
}

const RECORDS = [{ createdBy: 'rp-1' }, { createdBy: 'rp-1' },
  { createdBy: 'rp-1-receiver' }, { createdBy: 'gnap' },
  { createdBy: 'gnap' }, { createdBy: 'rs' }, { createdBy: 'bare' },
  { createdBy: 'nobody' }, { createdBy: ALICE }, {},
  { createdBy: 'rp-1', ownerPerson: { sub: 'x' } },
  { createdBy: 'rp-1', internalSurface: 'report' }];

function scoped(b, clock, chooser) {
  const module_ = b.at('ssf/application_sessions');
  const cases = [];
  const noted = [];
  for (let seed = 1; seed <= 60; seed += 1) {
    clock.restart(seed);
    const pick = chooser(seed * 11);
    const w = { live: [], ended: [], grants: [] };
    for (let i = 0; i < 4; i += 1) {
      const name = pick.of(['alice', 'bob']);
      const session = Object.assign({ id: 's' + i, subjectId: PEOPLE[name],
        user: { username: name }, expires: pick.of([0, clock.now() - 1,
          clock.now() + 9, clock.now() + 9]) }, plain(pick.of(PARTIES)));
      if (pick.int(4) === 0) {
        session.chosen = false;
      }
      if (pick.int(3)) {
        w.live.push(session);
      }
    }
    if (pick.int(2)) {
      w.grants.push({ id: 'g1', identifier: pick.of(['gnap', 'rp-1']),
                      username: pick.of(['alice', 'bob']),
                      live: pick.int(3) > 0 });
    }
    const map = new Map();
    map.lookup = function (key) {
      return Array.from(map.keys()).filter(function (id) {
        return module_.ApplicationSessions.personKeysOf(map.get(id))
          .indexOf(key) >= 0;
      });
    };
    const grantOf = function (id) {
      const found = w.grants.filter(function (one) {
        return one.id === id;
      })[0];
      return found ? { id: id, client: { identifier: found.identifier } }
        : null;
    };
    const self = new module_.ApplicationSessions(Object.assign(
      module_.ApplicationSessions.defaultDeps(), {
        ended: map, now: clock.now,
        nameForSubject: function (sub) {
          return Object.keys(PEOPLE).filter(function (name) {
            return PEOPLE[name] === sub;
          })[0] || '';
        },
        subjectForName: function (name) {
          return PEOPLE[name] || '';
        },
        loadAuthn: function () {
          return { sessionsHeldUnder: function (name, subject) {
            return w.live.filter(function (one) {
              return one.user.username === name || one.subjectId === subject;
            });
          }, sessionById: function (id) {
            return w.live.filter(function (one) {
              return one.id === id;
            })[0] || null;
          } };
        },
        loadApplications: function () {
          return { ssfAllowedEventsFor: function (by) {
            return APPS[by] || null;
          } };
        },
        loadRisc: function () {
          return { accountIdOf: function (subject) {
            return subject.phone_number ||
              String(subject.uri || '').replace(/^acct:/, '');
          } };
        },
        loadDirectory: function () {
          return { personByMail: function (mail) {
            return mail === 'alice@example.com' ? 'alice' : '';
          } };
        },
        loadGnapStore: function () {
          return { getGrant: grantOf, tokenByJti: function (jti) {
            return jti === 't1' ? { grantId: 'g1' } : null;
          }, grantsApprovedTo: function (client, username) {
            return w.grants.filter(function (one) {
              return one.identifier === client && one.username === username;
            });
          } };
        },
        loadGnapRevocation: function () {
          return { isLive: function (grant) {
            return grant.live;
          } };
        }
      }));
    // Sessions end, some of them twice.
    for (let i = 0; i < 4; i += 1) {
      const name = pick.of(['alice', 'bob', '']);
      const session = Object.assign({ id: pick.of(['s0', 's1', 'e' + i, '']),
        subjectId: name ? PEOPLE[name] : '', user: { username: name } },
                                    plain(pick.of(PARTIES)));
      clock.move(pick.of([1000, 60000]));
      self.noteEnded(session);
      noted.push({ run: seed, now: clock.now(), session: plain(session),
                   row: plain(map.get(session.id) || null) });
    }
    w.ended = plain(Array.from(map.entries()));
    const over = seed % 12 === 0 ? { 'ssf.applicationStreamScope': 'all' }
      : {};
    const asked = [];
    scopeSubjects().forEach(function (subject) {
      const record = pick.of(RECORDS);
      self.memo.clear();
      const said = b.under({ over: over }, function () {
        return self.scope(record, subject);
      });
      asked.push({ record: record, subject: subject,
                   scope: said === undefined ? 'none' : said });
    });
    cases.push({ now: clock.now(), over: over, world: plain(w),
                 asked: asked });
  }
  return { people: PEOPLE, apps: APPS, cases: cases, noted: noted };
}

// ---- the acts on an account -----------------------------------------------

function account(b) {
  const module_ = b.at('ssf/account_signals');
  const uses = b.at('common/mail_uses');
  const cert = b.helpers.ownRsaCertificates('jose')[0].certPem;
  let step = null;
  const emitters = {};
  ['emitCredentialChange', 'emitRiscAccountAct', 'emitDeviceEvent',
    'emitClaimsChange', 'claimsFanOut', 'emitIdentityAssuranceChange']
    .forEach(function (name) {
      emitters[name] = function (notice) {
        step.raised.push([name, plain(notice)]);
        return {};
      };
    });
  const kept = uses.fromAccountSignal;
  uses.fromAccountSignal = function (act, notice) {
    step.mailed.push([act, plain(notice)]);
  };
  const self = new module_.AccountSignals(Object.assign(
    module_.AccountSignals.defaultDeps(), { findSsf: function () {
      return emitters;
    } }));
  const notices = [{}, { username: 'alice', credentialType: 'app',
    changeType: 'create', via: '/portal' },
    { username: 'alice', mailed: true, mailNotice: false },
    { username: '', application: 'rp-1', credentialType: 'x509' },
    { workload: 'spiffe://x/y' }, { application: 7, act: 'mine' },
    { username: 'bob', changeType: '', mailNotice: true, pem: 'x',
      x509Issuer: 'CN=given', values: { a: 1 } },
    { username: 'bob', pem: cert, x509Serial: '' }, { pem: cert },
    { type: 'device-compliance-change', deviceId: 'd', act: 'device' }];
  const out = [];
  ['credentialChanged', 'certificateChanged', 'credentialChangeRequired',
    'recoveryActivated', 'credentialCompromised', 'optOutMoved',
    'deviceEvent', 'sessionsRevoked', 'claimsChanged', 'claimsFanOut',
    'assuranceChanged', 'applicationPurged', 'recoveryInformationChanged']
    .forEach(function (act) {
      notices.forEach(function (notice) {
        step = { raised: [], mailed: [] };
        self[act](plain(notice));
        const row = { act: act, notice: notice, raised: step.raised,
                      mailed: step.mailed };
        if (act === 'certificateChanged') {
          row.names = b.at('common/crypto')
            .certificateIdentifiers(notice.pem || '');
        }
        out.push(row);
      });
    });
  uses.fromAccountSignal = kept;
  const types = {};
  Object.getOwnPropertyNames(module_.AccountSignals).forEach(
    function (name) {
      if (/_CREDENTIAL_TYPE$/.test(name)) {
        types[name] = module_.AccountSignals[name];
      }
    });
  return { acts: out, types: types };
}

// ---- the service's own acts -----------------------------------------------

const USES = ['jose', 'tls', 'spiffe'];

// A scope's row: its authorities and the certificates people hold.
function hierarchyRow(pick, at, mark) {
  const row = { intermediate: { serialHex: '00a' + mark }, issuing: {},
                certs: {}, issuedKeyPairs: [] };
  USES.forEach(function (use, i) {
    if (pick.int(6)) {
      row.issuing[use] = { serialHex: '0' + mark + i, subject: 'CN=' + use,
        certificatePem: pick.of(['named ', '']) + use + mark,
        createdAt: at - 5000 };
    }
  });
  for (let i = 0; i < 7; i += 1) {
    row.certs['slot-' + i] = certificate(pick, at, row, i);
    row.certs['slot-' + i].slot = pick.of(['person:alice', 'person:bob',
      'application:rp-1', 'service', 'person:']);
    row.issuedKeyPairs.push(Object.assign(certificate(pick, at, row, 20 + i),
      { subjectKind: pick.of(['person', 'person', 'application', 'service',
                              undefined]),
        identifier: pick.of(['alice', 'rp-1', 'carol', '']),
        issuedAt: pick.of(['', 'nope',
                           new Date(at - 9000).toISOString(),
                           new Date(at - 1000).toISOString()]) }));
  }
  return row;
}

function certificate(pick, at, row, i) {
  const use = pick.of(USES);
  const tier = row.issuing[use];
  return { useCase: pick.int(12) ? use : '',
    serialHex: pick.int(12) ? '00C' + i + pick.int(3) : '',
    chainPem: pick.int(6) ? [tier ? tier.certificatePem : 'x'] : ['old'],
    notAfter: pick.of(['', new Date(at + 1e6).toISOString(),
                       new Date(at + 1e6).toISOString(),
                       new Date(at - 1).toISOString()]),
    holderSubject: pick.of([undefined, 'sub-alice', 'sub-gone']) };
}

// The act between the two halves: some authority is replaced.
function replaced(pick, at, rows) {
  const after = plain(rows);
  Object.keys(after).forEach(function (scope) {
    const row = after[scope];
    if (pick.int(4) === 0) {
      row.intermediate.serialHex = 'b' + pick.int(9);
    }
    Object.keys(row.issuing).forEach(function (use) {
      const how = pick.int(4);
      if (how === 0) {
        delete row.issuing[use];
      } else if (how === 1) {
        const tier = row.issuing[use];
        tier.serialHex = 'dd' + pick.int(9);
        tier.certificatePem = 'named new ' + use;
        Object.keys(row.certs).forEach(function (key) {
          const one = row.certs[key];
          if (one.useCase !== use) {
            return;
          }
          if (pick.int(4)) {
            one.serialHex = 'ee' + key.slice(-1);
            one.chainPem = [tier.certificatePem];
          } else if (pick.int(2)) {
            delete row.certs[key];
          }
        });
      }
    });
  });
  return after;
}

async function service(b, clock, chooser) {
  const module_ = b.at('ssf/service_signals');
  const revocation = b.at('common/pki_revocation');
  const REALMS = [{ id: 'default' }, { id: 'acme' }];
  const runs = [];
  for (let seed = 1; seed <= 60; seed += 1) {
    clock.restart(seed);
    const pick = chooser(seed * 13);
    const at = clock.now();
    const before = { '': hierarchyRow(pick, at, 1),
                     acme: hierarchyRow(pick, at, 2),
                     '*': hierarchyRow(pick, at, 3),
                     gone: hierarchyRow(pick, at, 4) };
    if (pick.int(3) === 0) {
      before.acme.intermediate = plain(before[''].intermediate);
    }
    const w = { rows: before, root: '01', revoked: [] };
    ['', 'acme'].forEach(function (scope) {
      const certs = before[scope].certs;
      w.revoked.push(scope + '|' + certs['slot-1'].useCase + '|' +
                     revocation.normalSerial(certs['slot-1'].serialHex));
    });
    let told = [];
    let keys = [];
    let current = '';
    const realms = { DEFAULT_ID: 'default', list: function () {
      return REALMS;
    }, get: function (id) {
      return REALMS.filter(function (one) {
        return one.id === id;
      })[0];
    }, run: function (realm, act) {
      const was = current;
      current = realm.id;
      try {
        return act();
      } finally {
        current = was;
      }
    } };
    const self = new module_.ServiceSignals(Object.assign(
      module_.ServiceSignals.defaultDeps(), {
        now: clock.now, realms: function () {
          return realms;
        },
        yieldTurn: function () {
          return Promise.resolve();
        },
        findSsf: function () {
          return { serviceKeyChanged: function (kind, notice) {
            keys.push({ realm: current, kind: kind, notice: plain(notice) });
            return { sent: 1 };
          } };
        },
        pki: function () {
          return { serviceRoot: function () {
            return w.root ? { serialHex: w.root } : null;
          }, rawRowFor: function (scope) {
            return w.rows[scope] || null;
          }, knownScopes: function () {
            return Object.keys(w.rows);
          } };
        },
        revocation: function () {
          return { normalSerial: revocation.normalSerial,
                   isRevoked: function (scope, use, serial) {
                     return w.revoked.indexOf(scope + '|' + use + '|' +
                       revocation.normalSerial(serial)) >= 0;
                   } };
        },
        tlsClient: function () {
          return { slotHolder: function (slot) {
            const parts = String(slot).split(':');
            return parts.length === 2 ? { kind: parts[0], id: parts[1] }
              : null;
          } };
        },
        crypto: function () {
          return { certificateIdentifiers: function (pem) {
            return { subject: /^named /.test(pem) ? 'CN=' + pem : '' };
          } };
        },
        nameForSubject: function (sub) {
          return sub === 'sub-alice' ? 'alice@' + current : '';
        },
        accountSignals: function () {
          const note = function (act) {
            return function (notice) {
              told.push({ realm: current, act: act, notice: plain(notice) });
              return Promise.resolve();
            };
          };
          return { credentialChanged: note('credentialChanged'),
                   credentialCompromised: note('credentialCompromised') };
        }
      }));
    const settled = async function () {
      for (let i = 0; i < 40; i += 1) {
        await Promise.resolve();
      }
      const answer = { told: told, keys: keys };
      told = [];
      keys = [];
      return answer;
    };
    const holdings = [];
    ['', 'acme', '*', 'gone', 'none'].forEach(function (scope) {
      [undefined, 'jose', 'spiffe'].forEach(function (use) {
        holdings.push({ scope: scope, use: use || null,
                        held: plain(self.holdingsOf(scope, use)) });
      });
    });
    const revocations = [];
    const reasons = ['keyCompromise', 'cACompromise', 'superseded', ''];
    for (const one of [['', 'intermediate', '10'], ['acme', 'intermediate',
      '0021'], ['acme', 'root', 'A2'], ['', 'root', '00a1'],
      ['', 'root', 'ffff'], ['', 'other', '10']]) {
      const reason = pick.of(reasons);
      const because = pick.of([{}, { via: '/x', reasonAdmin: 'Because.' }]);
      const answer = self.caRevoked(one[0], one[1], one[2], reason, because);
      revocations.push(Object.assign({ scope: one[0], ca: one[1],
        serial: one[2], reason: reason, because: because,
        answer: answer }, await settled()));
    }
    const scopes = ['', 'acme', '*'];
    const use = pick.of([undefined, undefined, 'tls']);
    const snapshot = self.snapshot(scopes, use);
    const after = replaced(pick, at, before);
    w.rows = after;
    const root = pick.int(5) ? w.root : '02';
    w.root = root;
    const because = pick.of([{}, { via: '/y', reason: 'superseded' }]);
    const answer = self.hierarchyChanged(snapshot, because);
    runs.push({ now: at, before: before, revoked: w.revoked, after: after,
      root: root, holdings: holdings, revocations: revocations,
      scopes: scopes, use: use || null, because: because,
      changed: Object.assign({ answer: answer }, await settled()) });
  }
  const keyed = [];
  let keys = [];
  let current = '';
  const self = new module_.ServiceSignals(Object.assign(
    module_.ServiceSignals.defaultDeps(), {
      realms: function () {
        return { DEFAULT_ID: 'default', list: function () {
          return REALMS;
        }, get: function (id) {
          return REALMS.filter(function (one) {
            return one.id === id;
          })[0];
        }, run: function (realm, act) {
          current = realm.id;
          return act();
        } };
      },
      findSsf: function () {
        return { serviceKeyChanged: function (kind, notice) {
          keys.push({ realm: current, kind: kind, notice: plain(notice) });
          return { sent: 1 };
        } };
      }
    }));
  ['*', '', 'acme', 'default', 'none'].forEach(function (realm) {
    [{ rotated: [{ unit: 'k', from: 'a', to: 'b' }], realm: 'x' },
      { rotated: [] }, {}, null].forEach(function (notice) {
      keys = [];
      self.keyChanged('jose', realm, notice);
      keyed.push({ realm: realm, notice: notice, keys: keys });
    });
  });
  return { runs: runs, keyed: keyed };
}

async function build(b, clock, chooser) {
  return { scoped: scoped(b, clock, chooser), account: account(b),
           service: await service(b, clock, chooser) };
}

module.exports = { build: build };
