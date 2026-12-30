// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: workload_grant_issue.js
//
// ===========================================================================
// AN AGENT IS ISSUED A WORKLOAD GRANT ABOUT ITSELF, AND NOBODY ELSE IS
// (#3517).
//
// 1. What it says: the agent and one server, for five minutes at the most
//    and never longer than the token it was asked for with; bound to the key
//    the request proved.
// 2. Whom it is for: one authorization server the client's application
//    lists, and never this one.
// 3. Who gets one: an agent's own authenticated client.
// 4. With what: the agent's own token, proven where it is bound.
// 5. How far: the delegation it runs on alone, and the policies.
//
// In process, for the module itself: each case is one question of
// `WorkloadGrantIssue.issue()`. Between two realms, over HTTP, it is
// `tests/protocol/sts_agent_wag.js`. The example is a records service, not
// the ticket's.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const kit = require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js');
  kit.inChild(async function (w) {
    const note = w.note;
    const Issue = w.load('oauth-oidc/workload_grant_issue');
    const applications = w.load('common/applications');
    const codes = w.load('common/error_codes');
    const HttpStatus = w.load('common/http_status');
    const T = 'urn:ietf:params:oauth:token-type:';
    const THERE = 'https://as.partner.example/' + w.stamp;
    const FAR = 'https://records.partner.example/' + w.stamp;
    const KEY = 'K'.repeat(43);
    const now = Math.floor(Date.now() / 1000);

    const desk = w.agent('desk');
    // The claims of the agent's own token, as introspection answers them.
    const own = function (agent, claims) {
      return Object.assign({ iss: w.ISSUER, sub: agent.urn,
        sts_agent: agent.urn, client_id: agent.client, iat: now,
        exp: now + 3600 }, claims || {});
    };
    const ask = function (agent, extra, claims) {
      return Issue.issue(Object.assign({ issuer: w.ISSUER,
        clientId: agent.client, clientAuthenticated: true,
        audiences: [THERE], permittedAudiences: [THERE, w.ISSUER],
        resources: [], scope: '', details: null, subjectToken: 'opaque',
        subjectTokenType: T + 'access_token',
        ownToken: function (token) {
          return token === 'opaque' ? own(agent, claims) : null;
        },
        svidAudiences: [w.ISSUER], agentSession: '', delegation: '',
        jkt: '', x5t: '', algorithm: undefined }, extra || {}));
    };
    const part = function (got, n) {
      return got.ok ? JSON.parse(Buffer.from(
        got.response.access_token.split('.')[n], 'base64url')) : {};
    };
    const refused = async function (what, code, error, agent, extra, claims) {
      const got = await ask(agent, extra, claims);
      note(got.ok === false && got.code === code && got.error === error &&
        !!got.sentence && got.sentence.indexOf('STS-') < 0,
      what + ' is refused', 'wanted ' + code + ' ' + error + ', got ' +
        JSON.stringify(got).slice(0, 500));
      return got;
    };

    // --- 1. What it says.
    const got = await ask(desk, { jkt: KEY });
    const c = part(got, 1);
    note(got.ok === true && got.response.token_type === 'N_A' &&
      got.response.issued_token_type === T + 'wag' &&
      got.response.refresh_token === undefined &&
      part(got, 0).typ === 'oauth-wag+jwt' && !!part(got, 0).kid,
    '1. an agent is issued a grant', JSON.stringify(got).slice(0, 500));
    note(c.iss === w.ISSUER && c.sub === desk.urn && c.aud === THERE &&
      !!c.jti && c.exp - c.iat === 300 && got.response.expires_in === 300,
    '1. about itself, for one server and five minutes', JSON.stringify(c));
    note(JSON.stringify(c.cnf) === JSON.stringify({ jkt: KEY }),
      '1. bound to the key the request proved', JSON.stringify(c.cnf));
    note(!JSON.stringify(c).includes('alice') && c.sts_agent === undefined &&
      c.client_id === undefined && c.act === undefined,
    '1. it says nothing of its owner or its client', JSON.stringify(c));
    const mutual = part(await ask(desk, { x5t: KEY }), 1);
    note(JSON.stringify(mutual.cnf) === JSON.stringify({ 'x5t#S256': KEY }),
      '1. or to its client certificate', JSON.stringify(mutual));
    const loose = await ask(desk);
    note(loose.ok === true && part(loose, 1).cnf === undefined &&
      part(loose, 1).jti !== c.jti, '1. and to none where none was proved',
    JSON.stringify(part(loose, 1)));
    const brief = part(await ask(desk, {}, { exp: now + 60 }), 1);
    note(brief.exp > now && brief.exp <= now + 60, '1. it does not outlive ' +
      'the token it was asked for with', JSON.stringify(brief));
    const said = part(await ask(desk, { scope: w.READ,
      resources: [FAR] }), 1);
    note(said.scope === w.READ && said.resource === FAR,
      '1. it repeats the scope and the resource', JSON.stringify(said));

    // --- 2. Whom it is for.
    for (const one of [[], [THERE, FAR], [THERE + ',' + FAR],
      [THERE + ' ' + FAR]]) {
      await refused('2. ' + JSON.stringify(one) + ' as the audience',
        'STS-AGENT-0971', 'invalid_target', desk, { audiences: one });
    }
    for (const one of [FAR, THERE + '/', THERE.toUpperCase(), w.ISSUER]) {
      await refused('2. the audience ' + one, 'STS-AGENT-0972',
        'invalid_target', desk, { audiences: [one] });
    }
    const listing = function (value, mode) {
      return applications.updateApplication(desk.client, { mode: mode || 'add',
        attribute: 'oauthWorkloadGrantAudience', value: value,
        actor: 'agk' });
    };
    note(applications.workloadGrantAudiencesOf(desk.client).length === 0 &&
      applications.workloadGrantAudiencesOf('').length === 0,
    '2. a client is allowed none until one is listed');
    w.must(listing(THERE), 'a listed server');
    note(applications.workloadGrantAudiencesOf(desk.client).join() ===
      THERE && applications.identityAssertionAudiencesOf(desk.client)
      .length === 0, '2. which is no permission to take a person there');
    for (const bad of ['as.example', 'ftp://as.example',
      'https://as.example/?a=1', 'https://a.example,https://b.example',
      'https://AS.example']) {
      const no = listing(bad);
      note(no.ok === false && codes.codeOf(no) === 'STS-REG-0390' &&
        /oauthWorkloadGrantAudience/.test(no.errors[0]),
      '2. listing ' + bad + ' is refused', JSON.stringify(no));
    }

    // --- 3. Who gets one.
    const unknown = await refused('3. a client that did not authenticate',
      'STS-AGENT-0970', 'invalid_client', desk,
      { clientAuthenticated: false });
    note(unknown.status === HttpStatus.UNAUTHORIZED, '3. with 401', unknown.status);
    const plain = 'agk-plain-' + w.stamp;
    w.must(applications.createApplication({ identifier: plain,
      protocols: ['oauth2'], fields: { oauthClientId: [plain] } }),
    'an ordinary client');
    await refused('3. a client that is no agent\'s', 'STS-AGENT-0973',
      'unauthorized_client', { client: plain, urn: desk.urn });
    await refused('3. a request with authorization_details',
      'STS-AGENT-0976', 'invalid_request', desk,
      { details: [{ type: 'x' }] });
    await refused('3. a request with an actor_token', 'STS-AGENT-0976',
      'invalid_request', desk, { actorToken: 'opaque' });

    // --- 4. With what.
    const other = w.agent('other');
    const notOwn = {
      'a person\'s token': { sub: 'urn:uuid:' + w.stamp },
      'a token of a person the agent acts for': { sub: 'alice',
        act: { sub: desk.urn } },
      'another agent\'s token': { sub: other.urn, sts_agent: other.urn },
      'a token issued to another client': { client_id: other.client },
      'a token that names no agent': { sts_agent: undefined },
      'another issuer\'s token': { iss: 'https://else.example' },
      'a token bound to a key nobody proved': { cnf: { jkt: KEY } },
      'a token bound in a way not known here': { cnf: { kid: 'x' } },
      'a token bound to nothing readable': { cnf: {} },
      'a token that is over': { exp: now - 1 },
      'a token with no end': { exp: undefined }
    };
    // The last two are judged when the grant is signed.
    for (const what of Object.keys(notOwn)) {
      await refused('4. ' + what, 'STS-AGENT-0974', 'invalid_request', desk,
        {}, notOwn[what]);
    }
    note((await ask(desk, { jkt: KEY }, { cnf: { jkt: KEY } })).ok === true,
      '4. a bound token is accepted with its key');
    await refused('4. a token that is not good now', 'STS-AGENT-0974',
      'invalid_request', desk, { subjectToken: 'revoked' });
    for (const type of ['id_token', 'refresh_token', 'jwt', 'wag', '']) {
      await refused('4. a subject_token of type "' + type + '"',
        'STS-AGENT-0974', 'invalid_request', desk,
        { subjectTokenType: type && T + type });
    }
    const broken = await refused('4. where the token cannot be read, it',
      'STS-AGENT-0977', 'temporarily_unavailable', desk,
      { ownToken: function () {
        throw new Error('the register is not there');
      } });
    note(broken.status === HttpStatus.SERVICE_UNAVAILABLE, '4. as something to ask again');

    // --- 5. How far.
    const night = w.agent('night');
    const row = w.delegate(w.alice, night, { unattended: true,
      audiences: [FAR], resources: [FAR] });
    const covered = await ask(night, { resources: [FAR] });
    note(part(covered, 1).resource === FAR &&
      part(covered, 1).scope === w.READ && covered.response.scope === w.READ,
    '5. an agent that runs alone is held to that delegation, whose scopes ' +
      'the grant names where the request names none',
    JSON.stringify(covered).slice(0, 500));
    const outside = async function (what, extra) {
      const no = await ask(night, extra);
      note(no.ok === false && no.error === 'access_denied' &&
        /^STS-AGENT-/.test(no.code), '5. ' + what + ' is refused',
      JSON.stringify(no).slice(0, 500));
    };
    await outside('a resource outside it',
      { resources: ['https://else.example/x'] });
    await outside('a server it does not name, with no resource', {});
    await outside('a scope outside it', { resources: [FAR],
      scope: w.WRITE });
    await outside('a delegation that is none', { resources: [FAR],
      delegation: 'none' });
    await outside('a session that is none', { resources: [FAR],
      agentSession: 'none' });
    w.must(w.delegations.narrow(row, { approval: 'ciba' }, 'agk'),
      'an approval is required');
    await refused('5. one that needs a person\'s approval',
      'STS-AGENT-0975', 'access_denied', night, { resources: [FAR] });
    w.must(w.delegations.revoke(row, 'agk'), 'it is revoked');
    await outside('one that is over', { resources: [FAR] });
    w.must(w.agents.act('suspend', { id: desk.id }, 'agk'), 'suspended');
    const stopped = await ask(desk);
    note(stopped.ok === false && stopped.status ===
      HttpStatus.BAD_REQUEST,
      '5. a suspended agent is issued none', JSON.stringify(stopped));
  });
}

module.exports = {
  name: 'workload_grant_issue',
  describe: 'An agent\'s own client is issued a workload authorization ' +
    'grant about that agent, for a listed server (#3517)',
  run: kit.child(childMain, 'agk-wgi', 60)
};
