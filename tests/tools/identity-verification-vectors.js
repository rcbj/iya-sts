// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: identity-verification-vectors.js
//
// ---------------------------------------------------------------------------
// AN IDENTITY VERIFICATION AN ADMINISTRATOR RECORDS (#444, `sts-mgmt-api`'s
// `identity_verifications.rs`): what the form and the JSON are read as, what
// is kept or refused of them, the list on the entry after each write, and
// what the write tells the receivers — as `common/identity_assurance.ts`
// answers. Written by `tests/tools/crypto-vectors.js` as
// `identity-verifications-node.json` (`STS_ONLY=identity-verifications`);
// read by `rust/crates/sts-mgmt-api/tests/identity_verification_vectors.rs`.
//
// THE CLASS IS THE REAL ONE, built over an entry, a clock and a listener of
// this file's. The entry is invented here.
//
// It needs the compiled tree: run it in the tests image.
// ---------------------------------------------------------------------------

const path = require('path');

const NOW = Date.parse('2026-09-23T10:00:00.123Z');
const FRAMEWORKS = ['de_aml', 'nist_800_63a', 'eidas'];
const ENTRY = { given_name: 'Dora', family_name: 'Keller',
                email: 'dora@example.com', birthdate: '1980-02-29',
                address: { locality: 'Testville', country: 'US' } };
// What only the persona says: no value of the entry.
const INVENTED = { nickname: 'Dodo' };

function evidence() {
  const of = function (type, more) {
    return Object.assign({ type: type }, more);
  };
  const passport = { type: 'passport', document_number: 'X1',
                     date_of_issuance: '2020-01-31',
                     date_of_expiry: '2030-01-31', unknown: { kept: 1 } };
  const document = function (more) {
    return of('document', { document_details:
      Object.assign({}, passport, more) });
  };
  const signature = { signature_type: 'qes', issuer: 'CN=x',
                      serial_number: '01', created_at: '2026-01-02T03:04Z' };
  const signed = function (more) {
    return of('electronic_signature', Object.assign({}, signature, more));
  };
  const out = [
    null, 'a', [], {}, of('unheard-of'), of(5), of(null), of('document'),
    of('document', { document_details: 'x' }),
    of('document', { document_details: { type: 'library_card' } }),
    document({}), document({ date_of_expiry: '31-01-2030' }),
    document({ date_of_expiry: null }), document({ created_at: 'x' }),
    of('electronic_record', {}),
    of('electronic_record', { record: { type: 'tax',
      source: { name: 'office' }, created_at: '2026-01-02T03:04:05Z' } }),
    of('electronic_record', { record: { type: 'document' } }),
    of('electronic_record', { record: {
      type: 'urn:sts:verifiable-credential' } }),
    of('vouch', { attestation: { type: 'written_attestation',
                                 voucher: { name: 'V' } } }),
    of('vouch', { attestation: { type: 'spoken' } }), signed({}),
    signed({ issuer: '' }), signed({ issuer: 5 }),
    signed({ serial_number: 'é'.repeat(512) }),
    signed({ serial_number: 'x'.repeat(513) }),
    signed({ created_at: null }), signed({ created_at: 'yesterday' }),
    signed({ created_at: undefined })
  ];
  ['', null, 'x', '2026-01-02T03:04:05+01:00'].forEach(function (time) {
    out.push(document({}), Object.assign(document({}), { time: time }));
  });
  [null, 'x', [], [null], [{}], [{ check_method: 'magic' }],
   [{ check_method: 'vpip', organization: 'o'.repeat(300), txn: '',
      time: 'x', more: 1 }, { check_method: 'bvr', txn: 't',
                              organization: 7,
                              time: '2026-01-02T03:04:05Z' }]]
    .forEach(function (checks) {
      out.push(Object.assign(document({}), { check_details: checks }));
    });
  return out;
}

function inputs() {
  const good = { trust_framework: 'de_aml' };
  const of = function (more) {
    return { verification: Object.assign({}, good, more),
             claims: ['given_name'] };
  };
  const out = [
    {}, { claims: ['given_name'] }, { verification: [], claims: 'email' },
    { verification: {}, claims: ['given_name'] },
    { verification: { trust_framework: ' de_aml ' }, claims: ' email ,,' },
    of({ trust_framework: 'urn:sts:demo' }), of({ trust_framework: 7 }),
    of({ trust_framework: 'unheard-of' }), of({ unknown: 'dropped' }),
    of({ assurance_process: null }), of({ assurance_process: 'x' }),
    of({ assurance_process: { policy: 'p' } }), of({ evidence: null }),
    of({ evidence: {} }), of({ evidence: [] }),
    of({ evidence: [evidence()[10], {}] }),
    { verification: JSON.stringify(good), claims: ['email', 'email'] },
    { verification: '  ', trust_framework: 'eidas', claims: 'email' },
    { verification: '"text"', trust_framework: 'eidas', claims: 'email' },
    { verification: good }, { verification: good, claims: [] },
    { verification: good, claims: ['groups', 'email', 'roles'] },
    { verification: good, claims: ['nickname', 'email', 'phone_number'] },
    { verification: good, claims: ['address', 'birthdate', 'given_name'] },
    { verification: good, claims: 5 }, { verification: good, claims: [' '] },
    { verification: good, claim_email: 'on', claim_given_name: 'on',
      claim_family_name: 'yes', claims: 'email' }
  ];
  [['assurance_level', 128], ['verification_process', 256]]
    .forEach(function (one) {
      [null, '', 5, 'x', 'x'.repeat(one[1]), 'x'.repeat(one[1] + 1)]
        .forEach(function (value) {
          out.push(of({ [one[0]]: value }));
        });
    });
  ['2026-09-23T10:00:00Z', '2026-09-23T10:00Z', '2026-09-23T10:00:00.5Z',
   '2026-09-23T10:00:00-05:30', '2026-09-23T10:00:00', '2026-09-23',
   '2026-02-31T10:00:00Z', '2026-13-01T10:00:00Z', '2026-00-01T10:00:00Z',
   '2026-01-32T10:00:00Z', '2026-01-00T10:00:00Z', '2026-01-01T24:00:00Z',
   '2026-01-01T24:00:01Z', '2026-01-01T24:00Z', '2026-01-01T23:60:00Z',
   '2026-01-01T23:59:60Z', '2026-01-01T25:00:00Z',
   '2026-01-01T00:00:00+24:00', '2026-01-01T00:00:00+23:60',
   '2026-01-01T00:00:00.123456789Z', '0000-01-01T00:00:00Z',
   '2026-01-01T24:00:00.000Z', '2026-01-01T24:00:00.001Z',
   '٢٠٢٦-01-01T00:00:00Z', '2026-09-23T10:00:00Z\n', 5, {}, null, '']
    .forEach(function (time) {
      out.push(of({ time: time }));
    });
  ['2026-02-31', '2026-02-32', '2026-13-01', '2026-1-1', '0000-01-01', 5]
    .forEach(function (date) {
      out.push(of({ evidence: [{ type: 'document', document_details:
        { type: 'visa', date_of_issuance: date } }] }));
    });
  evidence().forEach(function (one) {
    out.push(of({ evidence: [one] }));
  });
  out.push(of({ assurance_process: { x: 'y'.repeat(9000) } }));
  // The console's flat fields.
  const flat = { trust_framework: ' de_aml ', assurance_level: 'high',
    verification_process: 'p-1', time: '2026-09-23T10:00:00Z',
    claims: 'given_name,family_name', check_method: 'vpip',
    evidence_time: '2026-09-22T10:00:00Z', document_type: 'passport',
    document_number: ' X1 ', date_of_issuance: '2020-01-31',
    date_of_expiry: '', issuer_name: 'Office', issuer_country: 'DEU',
    record_type: 'tax', source_name: 'Office',
    attestation_type: 'digital_attestation', reference_number: 'r',
    voucher_name: 'V', signature_type: 'qes', signature_issuer: 'CN=x',
    serial_number: '01', created_at: '2026-01-02T03:04Z' };
  ['', 'document', 'electronic_record', 'vouch', 'electronic_signature',
   'unheard-of', 5].forEach(function (type) {
    out.push(Object.assign({}, flat, { evidence_type: type }));
    out.push({ trust_framework: 'de_aml', claims: 'email',
               evidence_type: type });
  });
  return out;
}

// What an entry may hold that nothing here wrote.
function heldLists() {
  const one = function (id, framework, level, claims, more) {
    return Object.assign({ id: id, recorded: '2026-01-01T00:00:00.000Z',
      source: 'admin', by: 'a', verification: {
        trust_framework: framework, assurance_level: level },
      claims: claims || { given_name: 'Dora' } }, more);
  };
  return ['', 'x', '{}', '[]', '[null, 5, {}]',
    JSON.stringify([{ verification: {}, claims: {}, id: 5, by: 'b' }]),
    JSON.stringify([one('1', 'de_aml', undefined)]),
    JSON.stringify([one('1', 'nist_800_63a', 'IAL2')]),
    JSON.stringify([one('1', ' NIST_800_63A ', ' ial3 ')]),
    JSON.stringify([one('1', 'nist_800_63a', 'ial4')]),
    JSON.stringify([one('1', 'eidas', 'IAL2')]),
    JSON.stringify([one('1', 'eidas', 'substantial'),
                    one('2', 'nist_800_63a', 'IAL1')]),
    JSON.stringify([one('1', 'de_aml', ''),
                    one('2', 'nist_800_63a', 'IAL1', { given_name: 'Doris',
                      address: { country: 'US', locality: 'Testville' } },
                    { evidenceRemoved: 'when', other: 'x' })]),
    JSON.stringify(Array.from({ length: 16 }, function (_, i) {
      return one(String(i + 1), 'de_aml', 'l' + i);
    }))];
}

// What a sign-in hands over (`recordAutomatic()`).
function signIns() {
  const own = { given_name: 'Dora', family_name: 'Other', nickname: 'Dodo',
                groups: ['a'],
                address: { country: 'US', locality: 'Testville' } };
  const certificate = { issuer: 'CN=x', serial: '01',
                        notBefore: '2026-01-02T03:04:05Z' };
  const before = JSON.stringify(['wallet', 'certificate', 'admin']
    .map(function (source, i) {
      return { id: String(i), recorded: '2026-01-01T00:00:00.000Z',
               source: source, by: 'b', verification: {
                 trust_framework: 'eidas' }, claims: { email: 'x' } };
    }));
  const out = [];
  ['', before].forEach(function (raw) {
    [{ claims: own }, { claims: own, format: 'dc+sd-jwt' }, { claims: {} },
     { claims: { groups: ['a'] } }, { claims: { email: 'other' } }]
      .forEach(function (facts) {
        out.push(['dora', raw, 'wallet', facts]);
        out.push(['dora', raw, 'certificate',
                  Object.assign({}, certificate, facts)]);
      });
  });
  [{ issuer: '', serial: '' }, { issuer: 'é'.repeat(600) },
   { serial: '9'.repeat(513) }, { notBefore: 'yesterday' },
   { notBefore: null }].forEach(function (more) {
    out.push(['dora', '', 'certificate',
              Object.assign({ claims: own }, certificate, more)]);
  });
  out.push(['nobody', '', 'wallet', { claims: own }]);
  return out;
}

// Lists with evidence, and the instants it is taken off at.
function kept() {
  const one = function (id, time, recorded, evidence) {
    return { id: id, recorded: recorded, source: 'admin', by: 'a',
             verification: { trust_framework: 'de_aml', time: time,
                             evidence: evidence }, claims: { email: 'x' } };
  };
  const some = [{ type: 'vouch' }];
  const day = '2026-01-02T00:00:00.000Z';
  return ['', JSON.stringify([
    one('a', '2026-03-04T05:06:07Z', day, some),
    one('b', '2026-03-04T05:06:07.001Z', day, some),
    one('c', '2026-03-04T06:06:07+01:00', day, some),
    one('d', undefined, day, some), one('e', 'no time', day, some),
    one('f', '2026-01-01T00:00:00Z', day, []),
    one('g', '2026-01-01T00:00:00Z', day, undefined),
    one('h', '2026-01-01T00:00:00Z', day, 'x')
  ]), JSON.stringify([one('i', undefined, undefined, some)])];
}

async function build(ROOT) {
  const { IdentityAssurance } = require(path.join(ROOT,
    'common/identity_assurance'));
  const defaults = IdentityAssurance.defaultDeps();
  const world = function (raw) {
    const state = { raw: raw, told: [] };
    state.of = new IdentityAssurance(Object.assign({}, defaults, {
      now: function () {
        return NOW;
      },
      config: Object.assign({}, defaults.config, { value: function (key) {
        if (key === 'oauth2.idaAutomaticVerifications') {
          return true;
        }
        return key === 'oauth2.idaTrustFrameworks'
          ? [' de_aml', 'nist_800_63a', 'urn:sts:demo', '', 'eidas', 'de_aml']
          : defaults.config.value(key);
      } }),
      credentials: Object.assign({}, defaults.credentials, {
        readIdaVerifications: function (name) {
          return name === 'dora' ? state.raw : '';
        },
        writeIdaVerifications: function (name, value) {
          state.raw = value;
          return name === 'dora';
        } }),
      claimAttributes: { requestedClaimsFor: function (name, names) {
        const all = Object.assign({}, ENTRY, INVENTED);
        const claims = {};
        const report = [];
        names.forEach(function (one) {
          if (name === 'dora' && all[one] !== undefined) {
            claims[one] = all[one];
            report.push({ requested: one,
                          source: INVENTED[one] ? 'persona' : 'directory' });
          }
        });
        return { claims: claims, report: report, unknown: [],
                 entryFound: name === 'dora' };
      } },
      signals: {
        claimsChanged: function (notice) {
          state.told.push({ claims: notice.claims(),
                            initiatingEntity: notice.initiatingEntity });
        },
        assuranceChanged: function (notice) {
          state.told.push({ level: { namespace: notice.namespace,
            current: notice.current, previous: notice.previous,
            direction: notice.direction } });
        } }
    }));
    return state;
  };
  // A record's id is random: it is told apart by being the one that is new.
  const bare = function (raw) {
    if (!raw) {
      return raw;
    }
    return JSON.parse(raw).map(function (one) {
      const named = Object.assign({}, one);
      if (typeof named.id === 'string' && named.id.length > 2) {
        named.id = 'new';
      }
      return named;
    });
  };
  const recordOne = function (who, raw, body) {
    const state = world(raw);
    const read = IdentityAssurance.fromForm(body);
    const done = state.of.record(who, read, 'an administrator');
    return { who: who, raw: raw, body: body, read: read, ok: done.ok,
             error: done.error || '', after: done.ok ? bare(state.raw) : null,
             told: state.told };
  };
  const records = inputs().map(function (body) {
    return recordOne('dora', '', body);
  });
  const good = { verification: { trust_framework: 'nist_800_63a',
                                 assurance_level: 'IAL2' },
                 claims: ['given_name'] };
  ['', '  ', 'nobody', ' dora '].forEach(function (who) {
    records.push(recordOne(who, '', good));
  });
  const lists = heldLists().map(function (raw) {
    records.push(recordOne('dora', raw, good));
    const state = world(raw);
    const removed = ['1', '2', '16', '', 'x'].map(function (id) {
      const at = world(raw);
      const done = at.of.remove('dora', id);
      return { id: id, ok: done.ok, error: done.error || '',
               after: done.ok ? at.raw : null, told: at.told };
    });
    return { raw: raw, records: state.of.list('dora'),
             level: IdentityAssurance.assuranceOf(state.of.list('dora')),
             releasable: state.of.releasable('dora'), removed: removed };
  });
  const automatic = signIns().map(function (one) {
    const state = world(one[1]);
    const done = state.of.recordAutomatic(one[0], one[2], one[3]);
    return { who: one[0], raw: one[1], kind: one[2], facts: one[3],
             skipped: done.skipped || '',
             after: done.ok ? bare(state.raw) : null };
  });
  const { IdaEvidenceRetention } = require(path.join(ROOT,
    'common/ida_evidence_retention'));
  const retention = new IdaEvidenceRetention(
    IdaEvidenceRetention.defaultDeps());
  const expired = [];
  kept().forEach(function (raw) {
    [Date.parse('2026-03-04T05:06:07Z'), Date.parse('2026-01-01T00:00:00Z'),
     NOW].forEach(function (cutoff) {
      const state = world(raw);
      const oldest = retention.oldestEvidence(state.of.list('dora'));
      const done = state.of.expireEvidence('dora', cutoff);
      expired.push({ raw: raw, cutoff: cutoff, oldest: oldest || null,
                     removed: done.removed, records: done.records });
    });
  });
  return { now: NOW, automatic: automatic, expired: expired,
           frameworks: FRAMEWORKS, entry: ENTRY,
           invented: Object.keys(INVENTED), persona: INVENTED,
           trustFrameworks: world('').of.trustFrameworks(),
           records: records, lists: lists };
}

module.exports = { build: build };
