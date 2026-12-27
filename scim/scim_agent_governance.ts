// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scim_agent_governance.ts
//
// ===========================================================================
// THE GOVERNANCE EXTENSION OF THE SCIM AGENT RESOURCE (#3028, section 23):
// the register's lifecycle in the words of
// draft-kushwaha-scim-agent-governance-00, and back. The draft is an
// individual submission and no conformance is claimed.
//
// THE REGISTER'S STATES ARE MORE THAN THE DRAFT'S, so several share one and
// `reason` tells them apart:
//
//   pending                established
//   active                 active
//   restricted             active,      reason `restricted`
//   suspended              suspended,   the reason that was recorded
//   expired                suspended,   reason `expired`
//   quarantined            quarantined, the reason that was recorded
//   revoked, terminated    archived,    reason `revoked`, `terminated`
//
// A STATE THAT IS WRITTEN BECOMES AN ACT of the register, and `act()` only
// names it. Who may make it, and whether it is allowed now, is asked where
// `/admin-api/agents` asks. What is refused here is what names no act.
//
// NO WRITE LIFTS A RESTRICTION. `active` is what a restricted agent already
// is, so a client that writes back what it read changes nothing; lifting is
// `unrestrict` at `/admin-api`. Nor does one go from quarantined to active:
// somebody releases it to suspended, and somebody resumes it.
//
// It reads nothing and stores nothing.
// ===========================================================================

import helpers = require('../common/helpers');

const URN = 'urn:ietf:params:scim:schemas:extension:agent:2.0:Governance';

const STATE_OF: Record<string, string> = Object.freeze({
  pending: 'established', active: 'active', restricted: 'active',
  suspended: 'suspended', expired: 'suspended', quarantined: 'quarantined',
  revoked: 'archived', terminated: 'archived'
});

// The lifecycles `reason` names, since their state does not.
const NAMED = Object.freeze(['restricted', 'expired', 'revoked',
  'terminated']);

interface Said {
  state: string;
  reason: string;
}

interface Asked {
  // The act to make, or '' for none.
  action: string;
  reason: string;
  // Why there is no such act, or ''.
  refused: string;
}

/**
 * The lifecycle of an agent as the draft says it, and what a write of it
 * asks of the register.
 */
class ScimAgentGovernance {
  /** The extension's URN. */
  static readonly SCHEMA = URN;

  /**
   * A lifecycle in the draft's words.
   *
   * @param lifecycle - the lifecycle a reader sees
   * @param reason - the reason recorded with the last change, or nothing
   * @returns the state and the reason, '' where there is none
   */
  static said(lifecycle: string, reason: unknown): Said {
    helpers.log.debug("Entering ScimAgentGovernance.said().");
    const named = NAMED.indexOf(lifecycle) >= 0;
    // `pending` can be an agent before its start, whose last change was some
    // other state's.
    const text = lifecycle === 'pending' ? '' : String(reason || '');
    helpers.log.debug("Leaving ScimAgentGovernance.said().");
    return { state: STATE_OF[lifecycle] || '',
             reason: named ? lifecycle : text };
  }

  /**
   * The act a written state asks for.
   *
   * @param asked - the state and the reason written, '' where not said
   * @param before - what the write is compared with (`said()`)
   * @param now - the agent's stored lifecycle and the one a reader sees
   * @param limited - whether a resume leaves it restricted
   * @returns the act and its reason, or why there is none
   */
  static act(asked: Said, before: Said, now: { stored: string;
      effective: string }, limited: boolean): Asked {
    helpers.log.debug("Entering ScimAgentGovernance.act(). " + asked.state);
    const turned = !!asked.state && asked.state !== before.state;
    // A PATCH of the state alone still carries the old reason.
    const reason = asked.reason === before.reason ? '' : asked.reason;
    const out: Asked = { action: '', refused: '',
      reason: NAMED.indexOf(reason) >= 0 ? '' : reason };
    const stored = now.stored;
    if (!turned) {
      if (reason === 'restricted' && now.effective === 'active') {
        out.action = 'restrict';
      } else if (reason) {
        out.refused = 'A reason is recorded with a change of the state. To ' +
          'restrict an active agent, give the reason restricted.';
      }
    } else if (asked.state === 'active') {
      out.action = now.effective === 'pending' ? 'activate' :
        ['suspended', 'expired'].indexOf(now.effective) >= 0 ? 'resume' : '';
      if (now.effective === 'quarantined') {
        out.refused = 'An agent in quarantine is released to suspended ' +
          'before it is resumed.';
      } else if (reason === 'restricted' && !(out.action === 'resume' &&
          limited) && now.effective !== 'restricted') {
        out.refused = 'Only an active agent is restricted.';
      }
    } else if (asked.state === 'suspended') {
      out.action = stored === 'quarantined' ? 'releaseQuarantine' :
        ['active', 'restricted'].indexOf(stored) >= 0 ? 'suspend' : '';
    } else if (asked.state === 'quarantined') {
      out.action = ['active', 'restricted', 'suspended'].indexOf(stored) >= 0
        ? 'quarantine' : '';
    } else if (asked.state === 'archived') {
      out.action = reason === 'terminated' ? 'terminate' : 'revoke';
    }
    // Compared with a read that is no longer true, a write may ask for what
    // the agent already is.
    const already = turned && STATE_OF[now.effective] === asked.state;
    if (already && !out.refused) {
      out.action = '';
    } else if (turned && (!out.action || before.state === 'archived')) {
      out.refused = out.refused || 'lifecycleState.state cannot go from ' +
        (STATE_OF[now.effective] || 'unknown') + ' to ' + asked.state + '.';
    }
    if (out.refused) {
      out.action = '';
    }
    helpers.log.debug("Leaving ScimAgentGovernance.act(). " +
                      (out.action || out.refused || 'None.'));
    return out;
  }
}

export = ScimAgentGovernance;
