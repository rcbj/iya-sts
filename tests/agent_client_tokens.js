// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_client_tokens.js
//
// ===========================================================================
// A CLIENT THAT BECOMES AN AGENT'S LOSES THE TOKENS IT HOLDS (#3028).
//
// The directory, the token register and the revocation are the real modules.
//
// 1. Recording a client revokes its access and refresh tokens, under every
//    name its application has, and nobody else's. One audit row counts them.
//    A second credential of the same client revokes nothing again.
// 2. So does an agent an LDAP client adds, modifies or renames into place.
// 3. Where the tokens cannot be revoked, the client is not recorded by any
//    of these doors and every token is as it was.
// 4. A token that names no agent and appears afterwards, as one another
//    process was minting would, is refused at use. An ordinary client's and
//    the agent's own are not.
// 5. A grant decided before the client was bound mints nothing unmarked.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function main() {
  const root = process.env.AGK_ROOT;
  require(root + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const stats = w.load('common/admin_stats');
    const helpers = w.load('common/helpers');
    const ldap = w.load('ldap/ldap_server');
    const applications = w.load('common/applications');
    const credentials = w.load('common/credentials');
    const codes = w.load('common/error_codes');
    const audit = w.load('common/audit');
    const renewal = w.load('oauth-oidc/agent_renewal');
    const oauth2 = w.load('oauth-oidc/oauth2');
    const ACTION = 'oauth2.authorization-change-revoked';
    let made = 0;
    const client = function (name, more) {
      const id = 'act-' + name + '-' + w.stamp;
      w.must(applications.createApplication({ identifier: id,
        protocols: ['oauth2'], fields: {
          oauthClientId: [id].concat(more || []) } }), name);
      return id;
    };
    const mint = function (clientId, typ, extra) {
      made += 1;
      const now = Math.floor(Date.now() / 1000);
      const claims = Object.assign({ iss: w.ISSUER, sub: clientId,
        client_id: clientId, typ: typ, aud: w.AUDIENCE, iat: now,
        exp: now + 3600, jti: 'act-' + made + '-' + w.stamp }, extra);
      helpers.signJwt(claims, { grant: 'client_credentials' });
      return claims;
    };
    const held = function (clientId) {
      return ['Bearer', 'Refresh', 'Bearer'].map(function (typ) {
        return mint(clientId, typ).jti;
      });
    };
    const live = function (jtis) {
      return jtis.filter(function (jti) {
        return !stats.isRevoked(jti);
      }).length;
    };
    const rows = function () {
      return audit.list().filter(function (row) {
        return row.action === ACTION;
      });
    };
    const agent = function (name) {
      const id = w.must(w.agents.act('create', { owner: 'alice-' + w.stamp,
        sponsor: 'alice-' + w.stamp, purpose: name }, 'act'), name).agent.id;
      w.must(w.agents.act('activate', { id: id }, 'act'), name);
      return id;
    };
    const bind = function (id, ref) {
      return w.agents.act('issueCredential',
        { id: id, kind: 'oauth-client', ref: ref }, 'act');
    };
    const entry = function (id) {
      return credentials.agentStore('readAgentEntry', [id]);
    };
    const documentOf = function (attributes) {
      return Object.keys(attributes).filter(function (name) {
        return name.toLowerCase() === 'stsagentcredential';
      })[0];
    };

    // 1.
    const second = 'act-second-' + w.stamp;
    const one = client('one', [second]);
    const other = client('other');
    const mine = held(one).concat(held(second));
    const theirs = held(other);
    const id = agent('one');
    const before = rows().length;
    w.note(live(mine) === 6 && live(theirs) === 3,
      '1. an agent with no client took nothing', live(mine));
    w.must(bind(id, one), 'its client');
    w.note(live(mine) === 0, '1. every token of the client is revoked, ' +
      'under both of its names', live(mine));
    w.note(live(theirs) === 3, '1. and nobody else\'s', live(theirs));
    const told = rows();
    const row = told[0] || {};
    w.note(told.length === before + 1 && row.detail &&
      row.detail.change === 'client-bound-to-agent' &&
      String(row.detail.revoked) === '6' && row.target === 'urn:uuid:' + id,
    '1. one audit row counts them', JSON.stringify(told).slice(0, 600));
    w.note(!mine.some(function (jti) {
      return JSON.stringify(row).indexOf(jti) >= 0;
    }), '1. and names none', JSON.stringify(row));
    const own = mint(one, 'Bearer', { sts_agent: 'urn:uuid:' + id });
    const card = w.agents.list({ agent: id }).agent.credentials[0].id;
    w.must(w.agents.act('rotateCredential', { id: id, credential: card,
      ref: one }, 'act'), 'the same client again');
    w.note(!stats.isRevoked(own.jti),
      '1. its own token outlives a new credential for the same client');

    // 2 and 3. A document that names a client, put in place each way.
    const sent = function (attributes) {
      return Object.keys(attributes).filter(function (name) {
        return ['createtimestamp', 'modifytimestamp', 'entryuuid',
          'memberof', 'stsagentrequestschema', 'stsagentresponseschema']
          .indexOf(name.toLowerCase()) < 0;
      }).map(function (name) {
        return { type: name, values: [].concat(attributes[name]) };
      });
    };
    // The timer keeps the process up: a write's answer waits for its commit
    // on one that does not.
    const socket = async function (operation, dn, rest) {
      const alive = setInterval(function () {}, 1000);
      try {
        return await ldap.performOperation(operation,
          Object.assign({ dn: dn, boundDn: '', channel: 'ldaps' }, rest));
      } finally {
        clearInterval(alive);
      }
    };
    // Development's anonymous writer may not change a protected field.
    const fields = w.load('common/protected_fields');
    const kept = { refusal: fields.refusal, changed: fields.changed };
    fields.refusal = function () {
      return null;
    };
    fields.changed = function () {
      return [];
    };
    const naming = function (ref) {
      const copy = entry(id);
      const key = documentOf(copy.attributes);
      return { dn: copy.dn, key: key, attributes: Object.assign({},
        copy.attributes, { [key]: [String([].concat(copy.attributes[key])[0])
          .split(JSON.stringify(one)).join(JSON.stringify(ref))] }) };
    };
    const uuid = w.load('common/crypto').randomUuid;
    let said = null;
    const place = async function (ref, outside) {
      const to = uuid();
      const from = naming(ref);
      from.attributes.cn = [to];
      Object.keys(from.attributes).forEach(function (name) {
        if (String([].concat(from.attributes[name])[0]) === id) {
          from.attributes[name] = [to];
        }
      });
      const dn = from.dn.split(id).join(to);
      said = await socket('add', outside ? 'cn=' + to + ',' + outside : dn,
        { attributes: sent(from.attributes) });
      if (outside) {
        said = [said, await socket('modifyDN', 'cn=' + to + ',' + outside,
          { newRdn: 'cn=' + to, newSuperior: dn.replace(/^[^,]+,/, '') })];
      }
      return !!entry(to);
    };
    const doors = {
      'the register': async function (ref) {
        return bind(agent('door'), ref).ok === true;
      },
      'an LDAP add': async function (ref) {
        return place(ref, '');
      },
      // The entry is written beside the agents and moved among them.
      'an LDAP rename': async function (ref) {
        return place(ref, credentials.agentStore('readAgentEntry', [id])
          .dn.replace(/^[^,]+,[^,]+,/, ''));
      },
      'an LDAP modify': async function (ref) {
        const to = agent('modified');
        const from = naming(ref);
        said = await socket('modify', entry(to).dn, { changes: [{
          operation: 'replace', modification: { type: from.key,
            values: from.attributes[from.key] } }] });
        return JSON.stringify(entry(to).attributes).indexOf(ref) >= 0;
      }
    };
    const revoke = stats.revokeFiledUnder;
    for (const name of Object.keys(doors)) {
      const ref = client('door-' + name.replace(/\W/g, ''));
      const jtis = held(ref);
      // It fails once it has revoked them.
      stats.revokeFiledUnder = function () {
        revoke.apply(stats, arguments);
        throw new Error('the store went away');
      };
      const failed = await doors[name](ref);
      stats.revokeFiledUnder = revoke;
      const written = rows()[0] || {};
      w.note(failed === false && live(jtis) === 3 &&
        w.agents.recordsClient(ref) === false,
      '3. ' + name + ' records no client whose tokens cannot be revoked',
      failed + ' ' + live(jtis));
      w.note(written.errorCode === 'STS-AGENT-0694' &&
        written.outcome === 'error',
        '3. ' + name + ': and the audit row says so',
        JSON.stringify([written, said]).slice(0, 400));
      const stored = await doors[name](ref);
      w.note(stored === true && w.agents.recordsClient(ref) === true &&
        live(jtis) === 0, '2. ' + name + ' that records a client revokes ' +
        'its tokens', stored + ' ' + live(jtis) + ' ' +
        JSON.stringify(said));
    }
    Object.assign(fields, kept);

    // 4.
    const late = mint(one, 'Bearer');
    w.note(!stats.isRevoked(late.jti) &&
      renewal.use(late).code === 'STS-AGENT-0395' &&
      renewal.ended(mint(second, 'Refresh')) === 'STS-AGENT-0395',
    '4. a token that names no agent is refused once its client is one\'s',
    JSON.stringify(renewal.use(late)));
    w.note(renewal.use(mint(other, 'Bearer', { scope: 'x' })).code === '' &&
      renewal.use(mint(other, 'Bearer', { scope: 'x' })).scope === 'x',
    '4. an ordinary client\'s is not');
    const asked = w.agents.recordsClient;
    w.agents.recordsClient = function () {
      throw new Error('unreadable');
    };
    w.note(renewal.use(mint(other, 'Bearer')).code === 'STS-AGENT-0395',
      '4. a register that cannot say refuses');
    w.agents.recordsClient = asked;
    // The directory itself, away: the register says so and not "no agent has
    // a client".
    const real = credentials.agentStore;
    credentials.agentStore = function (method) {
      if (method === 'anyAgentReference') {
        throw new Error('the directory is away');
      }
      return real.apply(credentials, arguments);
    };
    const away = renewal.use(mint(other, 'Bearer')).code;
    const advertised = w.agents.anyClient();
    credentials.agentStore = real;
    w.note(away === 'STS-AGENT-0395' && advertised === false,
      '4. nor does a directory that is away make it an ordinary client\'s',
      away + ' ' + advertised);

    // The token register's index, away: nothing is counted as revoked, so
    // the client is not recorded.
    const realms = w.load('common/realms');
    const unlisted = client('unlisted');
    const itsOwn = held(unlisted);
    const index = function (answer) {
      realms.setOnDemandReader({
        active: function (handle) {
          return handle === 'admin_stats.tokens';
        },
        journalled: function () {
          return false;
        },
        read: function () {
          return { present: false };
        },
        byIndex: answer
      });
    };
    // As the store answers it: what it cannot read is thrown where it was
    // asked strictly, and nothing otherwise.
    index(function (handle, realmId, value, strict) {
      if (strict) {
        throw new Error('the index is away');
      }
      return [];
    });
    const to = agent('unlisted');
    const unasked = bind(to, unlisted);
    realms.setOnDemandReader(null);
    w.note(unasked.ok === false && w.agents.recordsClient(unlisted) === false &&
      live(itsOwn) === 3, '3. nor is a client recorded where the index of ' +
      'its tokens cannot be read', JSON.stringify(unasked).slice(0, 300));
    w.note(bind(to, unlisted).ok === true && live(itsOwn) === 0,
      '3. and it is, with its tokens revoked, once it can be');

    // 5.
    const server = new oauth2.OAuth2Server(
      oauth2.OAuth2Server.defaultDeps());
    const minting = function (clientId, opts) {
      let code = '';
      try {
        server.refuseUndelegated(clientId, opts);
      } catch (e) {
        code = codes.codeOf(e.refusal || e) || String(e.message);
      }
      return code;
    };
    const cc = { grant: 'client_credentials' };
    w.note(minting(one, Object.assign({}, cc)) === 'STS-AGENT-0398',
      '5. the client\'s own token is not minted without its agent',
      minting(one, Object.assign({}, cc)));
    w.note(minting(one, Object.assign({ sts_agent: 'urn:uuid:' + id }, cc)) ===
      '' && minting(other, Object.assign({}, cc)) === '',
    '5. with it, and for an ordinary client, it is');
  });
}

module.exports = {
  name: 'agent_client_tokens',
  describe: 'An OAuth client that becomes an agent\'s loses the tokens it ' +
            'was issued before (#3028)',
  run: kit.child(main, 'agent-client-tokens', 25)
};
