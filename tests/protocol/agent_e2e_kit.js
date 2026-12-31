// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_kit.js
//
// ---------------------------------------------------------------------------
// ONE SCENARIO OF THE AGENT WHITE PAPER, OVER A LIST OF GATEWAYS (#3028).
//
//   e2e.play({
//     name: 'read-only', paper: '14.1', title: '...',
//     needs: ['exchanges', 'model'],
//     world: { people, agents, services, peers, issuers, rules, classes },
//     run: async function (s) { ... }
//   });
//
// `run` is called once for each gateway of the run, with a world of its own
// (`agent_e2e_world.js`). `s` is that world with three things more:
//
//   s.step(step)     ONE NUMBERED STEP OF THE PAPER, and the only way to put
//                    one in the report. See below.
//   s.can(name)      whether the gateway can (`agent_e2e_gateways.js`,
//                    CAPABILITIES). The first `false` runs the proof that it
//                    really cannot and puts the gap in the report.
//   s.check(what, f) a check beside the steps.
//   s.notCovered(what, why)  a part left out here, which the result names.
//
// and `s.connect()` proves each gap among `needs`, once the person's grant
// stands.
//
// FOUR WITNESSES HAVE TO AGREE AT A STEP. `facts` says once what is true, and
// each witness is held to it:
//
//   page       what a person's page shows
//   token      what a token says
//   received   what reached the tool, the peer or the model
//   audit      what the audit log recorded
//
// None may be left out. A step where one has nothing to say writes
// `{ none: 'why' }`, and the report shows the reason. `page` alone has a
// default: the auditor's own page of the audit rows the step names.
//
// EVERY GATEWAY RUNS even where an earlier one failed, and the job fails
// naming each that did. A world that passed is removed; one that failed is
// kept. `E2E_GATEWAYS=lab,contextforge` is a hand run over some.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const expectation = require('./expectation.js');
const adapters = require('./agent_e2e_gateways.js');
const worlds = require('./agent_e2e_world.js');
const reports = require('./agent_e2e_report.js');
const program = require('./agent_e2e_program.js');

const log = require('bunyan').createLogger({ name: 'agent_e2e_kit',
  level: process.env.LOG_LEVEL || 'info' });

const WITNESSES = ['page', 'token', 'received', 'audit'];
const DECISION = 'authzen.decision';
const OUTCOMES = ['done', 'refused'];
const APPROVALS = '/portal/agent-approvals';
const NOTHING_WAITS = 'Nothing is waiting.';
const PROVIDER_KEY = 'the model provider\'s key';
const REALM_WORD = 'the realm\'s word to the gateway';
// The gateways a run of this suite started, as the launcher starts them: all
// or none.
const NONE = 'STS_COMPANION_URL';

function chainOf(claims) {
  log.debug('Entering chainOf().');
  const out = [];
  for (let act = (claims || {}).act; act; act = act.act) {
    out.push(act.sub);
  }
  log.debug('Leaving chainOf().');
  return out;
}

/**
 * The scenario's side of one world.
 *
 * @param {object} scenario - what `play()` was given
 * @param {object} w - the world
 * @param {object} report - its page
 * @param {string[]} uncovered - what the run leaves out, added to here
 * @returns {object} `s`
 */
function stage(scenario, w, report, uncovered) {
  log.debug('Entering stage().');
  const s = Object.create(w);
  const gateway = w.gateway;
  const proven = {};
  const rows = [];
  let mark = 0;
  s.checks = 0;
  s.world = w;

  function what(name) {
    log.debug('Entering what().');
    log.debug('Leaving what().');
    return '[' + gateway.name + '] ' + name;
  }

  /** A check beside the steps. */
  s.check = function (name, fn) {
    log.debug('Entering check().');
    try {
      fn();
    } catch (e) {
      log.debug('Caught in check(): ' + ((e && e.message) || e));
      e.message = what(name) + ': ' + e.message;
      throw e;
    }
    s.checks += 1;
    log.info('  ok ' + what(name));
    log.debug('Leaving check().');
  };

  /** What this scenario leaves out here, and why: said in the log, in the
   * report and in the job's last line. It asserts nothing. */
  s.notCovered = function (name, why) {
    log.debug('Entering notCovered().');
    log.warn('NOT COVERED: ' + what(name) + ', because ' + why);
    uncovered.push(what(name) + ' (' + why + ')');
    report.add({ kind: 'gap', heading: 'Not covered: ' + name, say: why });
    log.debug('Leaving notCovered().');
  };

  // Every row that reached a party, once. No party but the provider may have
  // been given one of the run's secrets, the provider only its own key.
  async function collect() {
    log.debug('Entering collect().');
    for (const row of await w.arrived()) {
      // Another organization's issuer is shown the tokens it issued.
      const allowed = { model: [PROVIDER_KEY], signals: [REALM_WORD] }[
        row.party] || (/^issuer:/.test(row.party) ?
        Object.keys(w.secrets).filter(function (name) {
          return name.indexOf(worlds.IDENTITY) >= 0;
        }) : []);
      s.check('nothing that is somebody else\'s reached ' + row.party,
        function () {
          assert.deepStrictEqual(row.holds.filter(function (name) {
            return allowed.indexOf(name) < 0;
          }), []);
        });
      rows.push(row);
    }
    log.debug('Leaving collect().');
  }

  /** Everything that reached anybody in the last task, for a failure. */
  s.lately = async function () {
    log.debug('Entering lately().');
    const more = await w.arrived();
    log.debug('Leaving lately().');
    return rows.slice(mark).concat(more);
  };

  // What a gateway cannot do is proven while the person's grant stands, so
  // that nothing else can be what stopped it.
  s.connect = async function (who, agent, names) {
    log.debug('Entering connect(). ' + who);
    await w.connect(who, agent, names);
    for (const name of scenario.needs || []) {
      await s.can(name);
    }
    log.debug('Leaving connect().');
  };

  /** What reached a party since the last task began. */
  s.reached = async function (party) {
    log.debug('Entering reached(). ' + party);
    await collect();
    log.debug('Leaving reached().');
    return rows.slice(mark).filter(function (row) {
      return !party || row.party === party;
    });
  };

  // WHAT AN AGENT'S TOKEN CARRIES IS NEVER WIDER THAN ITS DELEGATION
  // (rcbj, 2026-12-28): a token that reached a tool with an agent in its
  // `act` chain, whoever presented it, a gateway included, names the
  // delegation it was issued on, and its scopes and audiences are that
  // delegation's. One taken past the delegation is what went wrong once,
  // with nothing failing, because the gateway asked before each call.
  async function delegationProblem(claims) {
    log.debug('Entering delegationProblem().');
    if (!claims || !claims.act) {
      log.debug('Leaving delegationProblem(). No agent acting.');
      return '';
    }
    if (!claims.relationshipId) {
      log.debug('Leaving delegationProblem(). None named.');
      return 'an agent acted and the token names no delegation: ' +
        JSON.stringify(claims).slice(0, 600);
    }
    const r = await kit.call('GET', w.base +
      '/admin-api/agent-delegations?relationship=' +
      encodeURIComponent(String(claims.relationshipId)));
    const held = (r.json || {}).relationship;
    if (!held) {
      log.debug('Leaving delegationProblem(). Unread.');
      return 'the delegation ' + claims.relationshipId + ' could not be ' +
        'read: ' + r.status + ' ' + String(r.text).slice(0, 300);
    }
    // A token carries a permission's last part, or the whole identifier.
    const scopes = String(claims.scope || '').split(/\s+/).filter(Boolean);
    const wider = scopes.filter(function (one) {
      return !(held.scopes || []).some(function (whole) {
        return whole === one || String(whole).endsWith('/' + one);
      });
    });
    const places = [].concat(held.audiences || [], held.resources || []);
    const elsewhere = [].concat(claims.aud || []).filter(function (one) {
      return places.indexOf(one) < 0;
    });
    log.debug('Leaving delegationProblem().');
    return wider.length || elsewhere.length
      ? 'wider than the delegation ' + claims.relationshipId + ': scopes ' +
        JSON.stringify(wider) + ', audiences ' + JSON.stringify(elsewhere) +
        '; it holds ' + JSON.stringify({ scopes: held.scopes,
          audiences: held.audiences, resources: held.resources })
      : '';
  }

  /** The call of a tool that ran since the last task began. Every call of
   * it that arrived is checked against the delegation its token names. */
  s.ran = async function (tool) {
    log.debug('Entering ran(). ' + tool);
    const found = (await s.reached(w.serviceOf(tool).party)).filter(
      function (row) {
        return row.tool === tool && row.ok;
      });
    for (const row of found) {
      const problem = await delegationProblem(row.claims);
      s.check('a token that reached ' + tool + ' is within its delegation',
        function () {
          assert.strictEqual(problem, '');
        });
    }
    log.debug('Leaving ran(). ' + found.length);
    return found[found.length - 1] || null;
  };

  // A task, or the rest of one, and everything that arrives counts from it.
  s.ask = async function (agent, asked) {
    log.debug('Entering ask().');
    await collect();
    mark = rows.length;
    const said = await w.ask(agent, asked);
    log.debug('Leaving ask().');
    return said;
  };
  s.askModel = async function (who, message) {
    log.debug('Entering askModel().');
    await collect();
    mark = rows.length;
    log.debug('Leaving askModel().');
    return w.askModel(who, message);
  };
  s.goOn = async function (agent, waiting) {
    log.debug('Entering goOn().');
    await collect();
    mark = rows.length;
    log.debug('Leaving goOn().');
    return w.goOn(agent, waiting);
  };

  /** The claims of the token an agent used at a place of its last task. */
  s.tokenFor = function (said, place) {
    log.debug('Entering tokenFor(). ' + place);
    const step = said.steps.filter(function (one) {
      return one.step === 'token' && (!place || one.place === place);
    })[0];
    log.debug('Leaving tokenFor().');
    return step ? step.claims : null;
  };

  /**
   * What an agent sends with a call that a person has to approve, for the
   * `meta` of `ask()`.
   *
   * @param {string} tool - the tool
   * @param {string} id - the agent's own id for the transaction
   * @param {object} terms - what else the person is shown, the same as the
   *   call's arguments
   * @returns {object} the `meta`
   */
  s.transaction = function (tool, id, terms) {
    log.debug('Entering transaction(). ' + id);
    const operation = w.serviceOf(tool).tools.filter(function (one) {
      return one.name === tool;
    })[0].operation;
    log.debug('Leaving transaction().');
    return { [tool]: { authorization_details: [Object.assign({
      type: 'agent_transaction', transaction_id: id, actions: [operation],
      identifier: w.resource(tool) }, terms)] } };
  };

  /** A check that a task waits for a person. */
  s.waits = function (said, name) {
    log.debug('Entering waits().');
    s.check(name, function () {
      assert.strictEqual(said.status, 'waiting',
                         JSON.stringify(said).slice(0, 1500));
    });
    log.debug('Leaving waits().');
  };

  /** A check that the last task ended, and that a tool did not run in it. */
  s.stopped = async function (said, tool, name) {
    log.debug('Entering stopped(). ' + tool);
    const ran = await s.ran(tool);
    s.check(name, function () {
      assert.notStrictEqual(said.status, 'waiting',
                            JSON.stringify(said).slice(0, 1500));
      assert.strictEqual(ran, null, JSON.stringify(ran));
    });
    log.debug('Leaving stopped().');
  };

  /**
   * A person denies what waits, on their page. The task ends, the tool does
   * not run, and the realm wrote down who denied it.
   *
   * @param {string} who - the person
   * @param {string} agent - whose task waits
   * @param {object} said - the task
   * @param {string} tool - the tool
   * @param {string} transaction - the agent's id for it
   * @returns {Promise<string>} what the page showed of it
   */
  s.denies = async function (who, agent, said, tool, transaction) {
    log.debug('Entering denies(). ' + transaction);
    const shown = await w.people[who].answer('', 'deny');
    const after = await s.goOn(agent, said);
    await s.stopped(after, tool, 'and is not made when ' + who +
                    ' denies it: ' + transaction);
    const r = await kit.call('GET', w.base + '/admin-api/audit?' +
      new URLSearchParams({ per: '200', action: 'agent.approval.denied' }));
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    const rows = r.json.events.filter(function (row) {
      return row.detail.transactionId === transaction;
    });
    s.check('the log says that ' + who + ' denied ' + transaction,
      function () {
        assert.strictEqual(rows.length, 1, JSON.stringify(
          r.json.events.map(function (row) {
            return { actor: row.actor,
                     transactionId: row.detail.transactionId };
          })).slice(0, 1500));
        assert.strictEqual(rows[0].outcome, 'refused');
        assert.strictEqual(rows[0].actor, w.people[who].username);
        assert.strictEqual(rows[0].detail.answeredBy,
                           w.people[who].username);
      });
    log.debug('Leaving denies().');
    return shown;
  };

  /** A check that nothing waits for a person, on their own page. */
  s.nothingWaits = async function (who, name) {
    log.debug('Entering nothingWaits(). ' + who);
    await w.people[who].open(APPROVALS);
    const page = await w.people[who].shows();
    s.check(name, function () {
      assert.ok(page.indexOf(NOTHING_WAITS) >= 0, page.slice(0, 800));
    });
    log.debug('Leaving nothingWaits().');
  };

  /** A message for a peer with no token for it: `{ answer, row }`. */
  s.stranger = function (peer) {
    log.debug('Entering stranger(). ' + peer);
    log.debug('Leaving stranger().');
    return adapters.stranger(s, peer);
  };

  /**
   * What the token for a service may do: the tool's scope where the gateway
   * asks for that, and else what was granted of all the service has.
   *
   * @param {string} agent - whose grant it is
   * @param {string} name - the tool that is called
   * @returns {string[]} the scopes
   */
  s.carries = function (agent, name) {
    log.debug('Entering carries(). ' + name);
    const service = w.serviceOf(name);
    const scopes = service.tools.filter(function (tool) {
      return !gateway.scopePerTool || tool.name === name;
    }).map(function (tool) {
      return tool.scope;
    }).filter(function (scope, at, all) {
      return all.indexOf(scope) === at &&
        w.grants[agent].scopes.indexOf(scope) >= 0;
    });
    log.debug('Leaving carries().');
    return scopes;
  };

  /**
   * Whose decision a call through this gateway was: the agent's, in the
   * session of the token the asker holds. Where the gateway asks the realm,
   * that is the caller's token; where the service does, it asks about its
   * own application, so the row names the service's client and the agent
   * behind the gateway, in the session of the token that arrived there and
   * on the delegation the gateway's exchange was decided on. A gateway
   * registered as an agent (the agent form) is the agent its token names
   * first, so the row is its own there.
   *
   * @param {string} agent - the agent behind the gateway
   * @param {object} said - what its task answered
   * @param {object} arrived - the row at the service, where one arrived
   * @returns {object} `{ session, agent, delegation }`
   */
  s.decided = function (agent, said, arrived) {
    log.debug('Entering decided().');
    const own = s.tokenFor(said);
    const caller = gateway.can.asksAuthzen;
    const claims = caller ? own : (arrived || {}).claims;
    log.debug('Leaving decided().');
    const named = caller || w.agents.gateway.standsIn ? agent : 'gateway';
    return { session: (claims || {}).sessionId, agent: named,
      delegation: caller ? w.grants[agent].id : w.grants[agent].onward };
  };

  /** Whether the gateway can. A gap is proven, once, and reported. */
  s.can = async function (name) {
    log.debug('Entering can(). ' + name);
    assert.ok(name in gateway.can, 'no capability is called ' + name);
    if (!gateway.can[name] && !proven[name]) {
      proven[name] = true;
      const found = await gateway.proofs[name](s);
      s.checks += 1;
      log.info('  ok ' + what('the gap is real: ' + name + '. ' + found));
      report.add({ kind: 'gap', heading: 'What ' + gateway.title +
        ' does not do: ' + adapters.WORDS[name], say: found });
    }
    log.debug('Leaving can().');
    return gateway.can[name];
  };

  // --- the witnesses -----------------------------------------------------

  // THE AGENTS A CHAIN NAMES, AND BENEATH THEM THE CLIENT THE PERSON SIGNED
  // IN TO (rcbj, 2026-12-30): a token for a person who signed in to the
  // world's web application names it beneath the first agent, as
  // `agent_act_chain.ts` nests it. Not a token about an agent (`subject`),
  // and not one whose first agent's token came from another organization
  // (`signedIn: false`). A client is compared by its client_id, whichever
  // way the realm writes it.
  function agentsAgree(facts, chain, told) {
    log.debug('Entering agentsAgree().');
    const want = facts.agents.map(function (name) {
      return w.agents[name].urn;
    });
    // The realm names the client a person signed in to once: where that
    // client is the innermost agent's own (one client, the agent signing the
    // person in itself), the agent's entry is that party, and nothing is
    // nested beneath it (`agent_act_chain.ts`, `sameParty()`).
    const innermost = w.agents[facts.agents[facts.agents.length - 1]] || {};
    if (facts.person && !facts.subject && facts.signedIn !== false &&
        w.webClient && innermost.client !== w.webClient) {
      want.push(w.webClient);
    }
    const bare = function (one) {
      return String(one).replace(/^urn:sts:client:/, '');
    };
    assert.deepStrictEqual(chain.map(bare), want.map(bare), told);
    log.debug('Leaving agentsAgree().');
  }

  // What a token says, against the facts.
  function tokenAgrees(facts, claims, whose) {
    log.debug('Entering tokenAgrees(). ' + whose);
    const told = whose + ' says ' + JSON.stringify(claims);
    assert.ok(claims, whose + ' cannot be read');
    if (claims.format) {
      otherAgrees(facts, claims, told);
      log.debug('Leaving tokenAgrees(). No token of ours.');
      return;
    }
    if (facts.person) {
      assert.strictEqual(claims.sub, w.people[facts.person].sub, told);
    }
    if (facts.subject) {
      assert.strictEqual(claims.sub, w.agents[facts.subject].urn, told);
    }
    if (facts.agents) {
      agentsAgree(facts, chainOf(claims), told);
    }
    if (facts.audience) {
      const party = w.services[facts.audience] || w.peers[facts.audience];
      assert.deepStrictEqual([].concat(claims.aud), [party ? party.audience
        : w.audience], told);
    }
    if (facts.scopes) {
      assert.deepStrictEqual(String(claims.scope || '').split(' ').sort(),
                             facts.scopes.slice().sort(), told);
    }
    if (facts.delegation) {
      assert.strictEqual(claims.relationshipId, facts.delegation, told);
    }
    log.debug('Leaving tokenAgrees().');
  }

  // A SAML assertion or a Kerberos ticket, which name people by their
  // accounts, and have no scope and no delegation's id. MIT Kerberos tells a
  // back end nothing of a delegate.
  function otherAgrees(facts, claims, told) {
    log.debug('Entering otherAgrees(). ' + claims.format);
    const kerberos = claims.format === 'kerberos';
    if (facts.person) {
      // MIT Kerberos writes an "@" that is part of a name with a backslash.
      const username = w.people[facts.person].username;
      assert.strictEqual(claims.sub, kerberos ? username.replace(/@/g,
        '\\@') + '@' + w.kerberosRealm : username, told);
    }
    if (facts.agents && kerberos) {
      assert.deepStrictEqual(chainOf(claims), [], told);
    } else if (facts.agents) {
      agentsAgree(facts, chainOf(claims), told);
    }
    if (facts.audience) {
      const at = w.backends[facts.audience];
      assert.strictEqual(claims.aud, kerberos ? at.principal : at.audience,
                         told);
    }
    log.debug('Leaving otherAgrees().');
  }

  async function receivedAgrees(facts, asked) {
    log.debug('Entering receivedAgrees(). ' + asked.at);
    const reached = await s.reached(asked.at);
    const of = reached.filter(function (row) {
      return !facts.tool || row.tool === facts.tool;
    });
    const good = of.filter(function (row) {
      return row.ok;
    });
    const told = asked.at + ' received ' + JSON.stringify(of);
    let text = '';
    if (facts.outcome === 'refused') {
      assert.strictEqual(good.length, 0, told);
      text = of.length ? 'The call arrived and was refused: ' +
        of[of.length - 1].why + '. Nothing was done.'
        : 'Nothing arrived.';
    } else {
      assert.strictEqual(good.length, asked.times || 1, told);
      const row = good[good.length - 1];
      if (row.claims) {
        tokenAgrees(facts, row.claims, 'the token at ' + asked.at);
      }
      if (asked.arguments) {
        assert.deepStrictEqual(row.arguments, asked.arguments, told);
      }
      text = (row.tool ? 'It ran ' + row.tool + ' with ' +
        JSON.stringify(row.arguments || {}) + '. ' : '') +
        (row.claims ? 'The token it was given is addressed to it and names ' +
          (facts.person || facts.subject || 'the agent') + '.'
          : 'It was given no token and nothing of the person\'s.');
    }
    log.debug('Leaving receivedAgrees().');
    return { text: text, row: good[good.length - 1] || of[of.length - 1] };
  }

  // The agent a step is about: the first of its token's that is not a
  // gateway, or undefined. A gateway is an application, never an agent
  // (rcbj, 2026-12-28), and has no delegation or session of its own.
  function agentOf(facts) {
    log.debug('Entering agentOf().');
    log.debug('Leaving agentOf().');
    return (facts.agents || []).filter(function (one) {
      return !(w.agents[one] || {}).standsIn;
    })[0];
  }

  // The audit log's row for the step, and why the service decided it.
  async function auditAgrees(facts, asked) {
    log.debug('Entering auditAgrees(). ' + asked.action);
    // The agent the row is about. A gateway is an application, never an
    // agent (rcbj, 2026-12-28): it has no session of its own, and its
    // exchange is recorded on the agent behind it, whose delegation decided
    // it. That the gateway acted is the token's `act`, which `facts.agents`
    // holds the step to.
    const agent = asked.agent || agentOf(facts);
    const query = Object.assign({ per: '200', action: asked.action },
      asked.session ? { session: asked.session } : {},
      asked.q ? { q: asked.q } : {});
    const r = await kit.call('GET', w.base + '/admin-api/audit?' +
      new URLSearchParams(query).toString());
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    const want = [agent ? w.agents[agent].urn.replace('urn:uuid:', '') : '',
      asked.delegation || (asked.agent ? '' : facts.delegation) || '',
      asked.has || ''].concat(asked.contains || []).filter(Boolean);
    const outcome = asked.outcome || (facts.outcome === 'refused' ? ''
      : 'success');
    const found = (r.json.events || []).filter(function (row) {
      const text = JSON.stringify(row);
      return row.action === asked.action && want.every(function (one) {
        return text.indexOf(one) >= 0;
      }) && (outcome ? row.outcome === outcome : row.outcome !== 'success') &&
        (!asked.code || row.errorCode === asked.code);
    });
    assert.ok(found.length, 'the audit log has no ' + asked.action + ' (' +
      (outcome || 'refused') + (asked.code ? ' ' + asked.code : '') +
      ') row with ' + want.join(', ') + ' for ' + JSON.stringify(query) +
      '. Its rows lack: ' + JSON.stringify((r.json.events || []).filter(
      function (row) {
        return row.action === asked.action;
      }).slice(0, 5).map(function (row) {
        return row.outcome + ' ' + row.errorCode + ' ' +
          want.filter(function (one) {
            return JSON.stringify(row).indexOf(one) < 0;
          }).join(', ');
      })) + ': ' + JSON.stringify((r.json.events || []).slice(0, 5)));
    // A session has a decision for each tool it was shown and each it called.
    // The row meant is the one about this tool being called.
    const seen = [];
    let row = found[0];
    let why = '';
    for (const one of found) {
      const id = (one.detail || {}).decisionId;
      if (asked.action !== DECISION) {
        break;
      }
      assert.ok(id, 'the row of a decision does not say which: ' +
        JSON.stringify(one));
      const d = await kit.call('GET', w.base + '/admin-api/agent-decisions?' +
        'id=' + encodeURIComponent(id));
      const made = (d.json || {}).decision || {};
      assert.ok(made.decision, 'the decision ' + id + ' cannot be read: ' +
        d.text.slice(0, 300));
      seen.push(made.decision + ' ' + made.operation + ' ' + made.resource);
      const tool = facts.tool && w.serviceOf(facts.tool).tools.filter(
        function (it) {
          return it.name === facts.tool;
        })[0];
      if (!tool || (made.resource === w.resource(facts.tool) &&
          made.operation === (asked.operation || tool.operation))) {
        const policy = made.policy || {};
        row = one;
        why = made.decision + ', because ' + made.why + (policy.name
          ? ' (policy ' + policy.name + ', revision ' + policy.revision + ')'
          : ' (no policy had to be asked)');
        break;
      }
    }
    assert.ok(why || !seen.length, 'no decision is about ' +
      (asked.operation || 'calling') + ' ' + facts.tool + ': ' +
      seen.join('; '));
    log.debug('Leaving auditAgrees().');
    return { row: row, query: query, why: why };
  }

  // The auditor's own page of the row, where a step names no other page.
  async function auditPage(found) {
    log.debug('Entering auditPage().');
    const row = found.row;
    const shown = await w.people.auditor.audit(found.query);
    const mine = shown.filter(function (text) {
      return text.indexOf(row.action) >= 0 && text.indexOf(row.outcome) >= 0 &&
        (!row.errorCode || text.indexOf(row.errorCode) >= 0) &&
        Object.keys(row.detail || {}).every(function (key) {
          return text.indexOf(key + '=' + row.detail[key]) >= 0;
        });
    });
    assert.ok(mine.length, 'none of the ' + shown.length + ' rows the ' +
      'auditor\'s page shows is ' + JSON.stringify(row) + ': ' +
      shown.slice(0, 5).join(' | '));
    log.debug('Leaving auditPage().');
    return 'The auditor finds the row in the audit log.';
  }

  async function pageAgrees(facts, asked) {
    log.debug('Entering pageAgrees().');
    const person = w.people[asked.who];
    let text = asked.text;
    if (asked.delegation) {
      text = await person.delegation(asked.delegation);
    } else if (asked.open) {
      await person.open(asked.open);
      text = await person.shows(asked.css);
    } else if (text === undefined) {
      text = await person.shows(asked.css);
    }
    const want = [].concat(asked.shows || []);
    if (asked.delegation) {
      // The page is held to the facts whether or not the step repeats them.
      want.push.apply(want, (facts.scopes || []).concat(
        agentOf(facts) ? [w.agents[agentOf(facts)].displayName] : []));
    }
    want.forEach(function (one) {
      assert.ok(text.indexOf(one) >= 0, asked.who + '\'s page does not ' +
        'show ' + one + ': ' + text.replace(/\s+/g, ' ').slice(0, 900));
    });
    [].concat(asked.hides || []).forEach(function (one) {
      assert.ok(text.indexOf(one) < 0, asked.who + '\'s page shows ' + one);
    });
    log.debug('Leaving pageAgrees().');
    return asked.who + '\'s page shows ' + (want.join(', ') ||
      'what it should') + '.';
  }

  /**
   * One numbered step of the paper: what is true, and the four who say so.
   *
   * @param {object} step -
   *   `number`   the paper's
   *   `say`      one plain sentence of who did what, for the report
   *   `facts`    `person` or `subject` (an agent that works for nobody),
   *              `agents` with the last to act first, `audience` (a service,
   *              a peer or 'gateway'), `scopes`, `delegation`, `tool`,
   *              `outcome`: 'done' or 'refused'
   *   `page`     `{ who, delegation | open | text, css, shows, hides }`
   *   `token`    claims, or 'received' for those of the token that arrived
   *   `received` `{ at, times, arguments }`; `at` is 'service:x', 'peer:x'
   *              or 'model'
   *   `audit`    `{ action, session | q, agent, delegation, outcome, code,
   *              contains }`, and for a decision `operation`, where it was
   *              about something else than calling `facts.tool`
   *   or `{ none: 'why' }` for any of the four
   * @returns {Promise<object>} `{ row, audit }`: what arrived and the audit
   *   row
   */
  s.step = async function (step) {
    log.debug('Entering step(). ' + step.number);
    const facts = step.facts || {};
    const title = 'Step ' + step.number + ': ' + step.say;
    assert.ok(step.number && step.say && OUTCOMES.indexOf(facts.outcome) >= 0,
      'a step has a number, a sentence, and facts with an outcome');
    WITNESSES.forEach(function (name) {
      assert.ok(step[name] || (name === 'page' && step.audit &&
        !step.audit.none), title + ' does not say what the ' + name +
        ' shows. Write { none: \'why\' } where it can show nothing.');
    });
    const out = {};
    const lines = [];
    const claims = {};
    const pictures = [];
    try {
      if (step.received.none) {
        lines.push(['Received', step.received.none]);
      } else {
        const got = await receivedAgrees(facts, step.received);
        out.row = got.row;
        lines.push(['Received', got.text]);
      }
      if (step.token.none) {
        lines.push(['Token', step.token.none]);
      } else {
        const said = step.token === 'received' ? (out.row || {}).claims
          : step.token;
        tokenAgrees(facts, said, 'the token');
        claims['What the token says'] = said;
        lines.push(['Token', 'For ' + (facts.person || facts.subject) +
          (facts.agents && facts.agents.length ? ', acted on by ' +
            facts.agents.join(', then ') : '') + ', addressed to ' +
          (facts.audience || 'one place') + ', for ' + said.scope + '.']);
      }
      if (step.audit.none) {
        lines.push(['Audit log', step.audit.none]);
      } else {
        const found = await auditAgrees(facts, step.audit);
        out.audit = found.row;
        lines.push([found.why ? 'Iya-STS decided' : 'Iya-STS recorded',
          found.why || found.row.summary]);
        lines.push(['Audit log', found.row.action + ', ' +
          found.row.outcome + (found.row.errorCode ? ', ' +
            found.row.errorCode : '') + ', row ' + found.row.seq + '.']);
        if (!step.page) {
          lines.push(['Page', await auditPage(found)]);
          pictures.push([report.picture(await w.people.auditor.screenshot()),
            'The audit log, as the auditor sees it']);
        }
      }
      if (step.page && step.page.none) {
        lines.push(['Page', step.page.none]);
      } else if (step.page) {
        lines.push(['Page', await pageAgrees(facts, step.page)]);
        pictures.push([report.picture(step.page.picture ||
          await w.people[step.page.who].screenshot()),
        'What ' + step.page.who + ' sees']);
      }
    } catch (e) {
      log.debug('Caught in step(): ' + ((e && e.message) || e));
      e.message = what(title) + ' ' + e.message;
      throw e;
    }
    s.checks += 1;
    log.info('  ok ' + what(title));
    report.add({ heading: 'Step ' + step.number, say: step.say, rows: lines,
                 claims: claims, pictures: pictures });
    log.debug('Leaving step().');
    return out;
  };

  log.debug('Leaving stage().');
  return s;
}

// How a run names a gateway form (rcbj, 2026-12-29): the gateway is always
// an application, and in the agent form it is ALSO registered as an agent.
function formed(name, form) {
  log.debug('Entering formed().');
  log.debug('Leaving formed().');
  return name + (form === 'agent' ? ' also registered as an agent'
    : ' as an application');
}

// One scenario over one gateway, in one of its forms (`worlds.GATEWAY_FORMS`).
// Answers how many checks passed.
async function once(scenario, gateway, uncovered, form) {
  log.debug('Entering once(). ' + gateway.name + ' ' + form);
  const root = chain.serviceBase();
  const secrets = {};
  // The application form's report keeps its place, which the films read.
  const report = reports.open({ scenario: scenario.name,
    paper: scenario.paper, title: scenario.title, gateway: gateway.name +
      (form === 'agent' ? '-as-agent' : ''),
    gatewayTitle: gateway.title + (form === 'agent'
      ? ' (also registered as an agent)' : ''),
    version: await gateway.version(),
    limits: gateway.limits }, function () {
    return secrets;
  });
  // A world that is not the same behind every gateway is a function of it.
  const spec = Object.assign({ title: scenario.title },
    typeof scenario.world === 'function' ? scenario.world(gateway)
      : scenario.world, { gatewayForm: form });
  const state = {};
  let failed = null;
  let s = null;
  try {
    const w = await worlds.make(root, spec, gateway, state);
    w.secrets = Object.assign(secrets, w.secrets);
    await gateway.setUp(w);
    if ((spec.peers || []).length) {
      await w.peerUp();
    }
    s = stage(scenario, w, report, uncovered);
    await scenario.run(s);
    await s.reached();
  } catch (e) {
    log.debug('Caught in once(): ' + ((e && e.message) || e));
    failed = e;
    for (const name of Object.keys((state.w || {}).people || {})) {
      const person = state.w.people[name];
      if (person.started()) {
        const image = await person.screenshot().catch(function (x) {
          log.warn('no picture of ' + name + '\'s page: ' + x.message);
          return null;
        });
        if (image) {
          report.add({ kind: 'failed', heading: 'Where ' + name + ' was when ' +
            'it failed', say: '', pictures: [[report.picture(image), name]] });
        }
      }
    }
    const lately = s ? await s.lately().catch(function (x) {
      log.warn('what arrived is not known: ' + x.message);
      return [];
    }) : [];
    log.info('what arrived in the last task: ' + JSON.stringify(lately));
    // An error may quote what it was given. The log has all of it.
    report.add({ kind: 'failed', heading: 'It failed here', claims: {
      'What arrived in the last task': lately },
      say: String(e.message).replace(/eyJ[A-Za-z0-9_.-]+/g, '(a token)')
        .slice(0, 3000) });
  }
  if (state.w) {
    try {
      await gateway.close(state.w);
      await state.w.close(null);
      if (!failed) {
        // A product service holds the removal to a transaction of the
        // default realm's, which the world's own naming does not cover.
        const back = state.w.mode === 'product' ? program.names(root) : null;
        try {
          await kit.admin(root, '/realms/remove', { id: state.w.id });
        } finally {
          if (back) {
            back();
          }
        }
      }
    } catch (e) {
      log.debug('Caught in once(): ' + ((e && e.message) || e));
      failed = failed || e;
    }
  }
  if (failed) {
    log.debug('Leaving once(). Failed.');
    throw failed;
  }
  log.info('[' + formed(gateway.name, form) + '] ' + s.checks +
           ' checks passed; ' +
           report.directory + '/index.html');
  log.debug('Leaving once().');
  return s.checks;
}

/**
 * Runs a scenario over every gateway this run has.
 *
 * @param {object} scenario - see the header
 */
async function play(scenario) {
  log.debug('Entering play(). ' + scenario.name);
  try {
    if (!process.env[NONE]) {
      expectation.declineToRun(log, 'this run has no companion (' + NONE +
        ' is unset), and the agents and services of a scenario live there.');
      log.debug('Leaving play(). Skipped.');
      return;
    }
    const asked = String(process.env.E2E_GATEWAYS || '').split(',')
      .filter(Boolean);
    const here = adapters.all.filter(function (one) {
      return one.here() && (!asked.length || asked.indexOf(one.name) >= 0);
    });
    adapters.all.forEach(function (one) {
      if (here.indexOf(one) < 0) {
        log.warn('  [skip] over ' + one.name + ' — ' + (one.here()
          ? 'E2E_GATEWAYS leaves it out. ' : 'this run has none. ') +
          './run-tests.sh starts the products in the modes ' +
          'STS_TEST_AGENT_GATEWAYS_MODES names (none by default).');
      }
    });
    assert.ok(here.length, 'no gateway to run over');
    let checks = 0;
    const failures = [];
    const uncovered = [];
    // EVERY SCENARIO RUNS IN BOTH FORMS OF THE GATEWAY (rcbj, 2026-12-29:
    // "let's do every use case both ways"): as an application, the default
    // and the documents' form, and as an application ALSO registered as an
    // agent, below the caller's delegation; the gateway is always an
    // application. `GW_FORM=application` or `GW_FORM=agent` runs one.
    const forms = worlds.GATEWAY_FORMS.filter(function (one) {
      return !process.env.GW_FORM || process.env.GW_FORM === one;
    });
    assert.ok(forms.length, 'GW_FORM is one of ' +
      worlds.GATEWAY_FORMS.join(', '));
    for (const form of forms) {
      for (const gateway of here) {
        const named = formed(gateway.name, form);
        try {
          checks += await once(scenario, gateway, uncovered, form);
        } catch (e) {
          log.error('[' + named + '] ' + ((e && e.stack) || e));
          failures.push(named + ': ' + String((e && e.message) || e)
            .slice(0, 400));
        }
      }
    }
    assert.strictEqual(failures.length, 0, 'failed over ' +
      failures.join('\n'));
    log.info(checks + ' checks passed over ' + here.map(function (one) {
      return one.name;
    }).join(', ') + ', the gateway ' + forms.map(function (form) {
      return formed('', form).trim();
    }).join(' and ') +
      (uncovered.length ? '; NOT COVERED: ' + uncovered.join('; ') : '') +
      '. Test completed successfully.');
  } catch (e) {
    log.error((e && e.stack) || String(e));
    process.exitCode = 1;
  }
  log.debug('Leaving play().');
}

module.exports = { play: play };
