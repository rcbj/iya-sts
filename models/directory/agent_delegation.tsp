// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/agent_delegation.tsp
//
// Written by hand (#3028, sections 6 and 7). THIS IS THE SOURCE of one
// delegation relationship. models/main.tsp imports it. The attribute
// numbers below are the OIDs, from 1717, and the class is stsDelegation.
// Recording a row confers no authority. OAuth, GNAP and WS-Trust only
// project it.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

@entry(#{
  id: "agentDelegation",
  source: "./agent_delegations",
  container: "ou=delegations",
  ownContainer: true,
  authored: true,
  section: "docs/v1.3.x/delegation.md",
  note: "One delegation relationship. The delegator and the delegate are a person, a group, an application, or an agent. The row is a constraint. It is not a grant of authority.",
  key: "cn",
  naming: #{
    attribute: "cn",
    what: "The relationship id, a UUID this service assigns."
  },
  objectClasses: #[
    #{
      name: "top",
      standard: true,
      what: "The abstract class every entry carries."
    },
    #{
      name: "stsDelegation",
      where: "this service (#3028)",
      standard: false,
      what: "The delegation relationship: who delegated, to whom, the sponsor, and the constraints. Not an agent."
    }
  ]
})
model AgentDelegation {
  @protectedField(#{why: "It names the entry: the relationship id, a UUID."})
  @attr(#{
    kind: "single",
    what: "The relationship id, a UUID this service assigns."
  })
  cn?: string;

  // OID 1717.
  @protectedField(#{why: "It decides whose authority is passed on."})
  @attr(#{
    kind: "single",
    what: "Who delegated. A person DN, a group DN, an application DN, an agent id urn:uuid, or a DN directly under ou=agents."
  })
  stsDelegationDelegator?: string;

  // OID 1718.
  @protectedField(#{why: "It decides who may use it."})
  @attr(#{
    kind: "single",
    what: "Who received the delegation, in the same forms as the delegator. The reverse order is a different relationship."
  })
  stsDelegationDelegate?: string;

  // OID 1719.
  @protectedField(#{why: "It decides who answers for it."})
  @attr(#{
    kind: "single",
    what: "The sponsor. A person, a group, or an application. Not an agent."
  })
  stsDelegationSponsor?: string;

  // OID 1720.
  @protectedField(#{why: "A bound of what is passed on."})
  @attr(#{
    kind: "multi",
    what: "A scope the relationship allows. A child cannot add one. Empty allows nothing."
  })
  stsDelegationScope?: string[];

  // OID 1721.
  @protectedField(#{why: "A bound of what is passed on."})
  @attr(#{
    kind: "multi",
    what: "An audience the relationship allows. A child cannot add one."
  })
  stsDelegationAudience?: string[];

  // OID 1722.
  @protectedField(#{why: "A bound of what is passed on."})
  @attr(#{
    kind: "multi",
    what: "A resource the relationship allows. A child cannot add one."
  })
  stsDelegationResource?: string[];

  // OID 1723.
  @protectedField(#{why: "A bound of what is passed on."})
  @attr(#{
    kind: "multi",
    what: "An operation the relationship allows. A child cannot add one."
  })
  stsDelegationOperation?: string[];

  // OID 1724.
  @protectedField(#{why: "A bound of how far it is passed on."})
  @attr(#{
    kind: "single",
    what: "How many hops this relationship may still cover, including itself. A human-to-agent grant defaults to 1. A child cannot exceed the parent's remaining depth."
  })
  stsDelegationDepth?: DirectoryInteger;

  // OID 1725.
  @protectedField(#{why: "A bound of how long it may be used."})
  @attr(#{
    kind: "single",
    what: "When the relationship expires, as an ISO-8601 instant. A grant with none is refused. A child cannot outlast the parent."
  })
  stsDelegationExpiresAt?: string;

  // OID 1726.
  @protectedField(#{why: "It decides whether it may be used."})
  @attr(#{
    kind: "single",
    what: "The stored status: active, suspended, or revoked. An agent's lifecycle does not change it."
  })
  stsDelegationStatus?: string;

  // OID 1727.
  @protectedField(#{why: "The record of who changed the status."})
  @attr(#{
    kind: "single",
    what: "The status history, as one JSON value: at, act, from, and to. Not inferred from an agent."
  })
  stsDelegationHistory?: DirectoryJson;

  // OID 1728.
  @protectedField(#{why: "It decides which delegation bounds it."})
  @attr(#{
    kind: "single",
    what: "The parent relationship's id, or absent on a root. Revoking the parent revokes every child."
  })
  stsDelegationParent?: string;

  // OID 1729.
  @protectedField(#{why: "It decides who it may be passed on to."})
  @attr(#{
    kind: "multi",
    what: "An agent a further delegation may name. It may be named before it is registered; a delegation to it is refused until it is. A child cannot add one, and cannot name a delegate that is not here."
  })
  stsDelegationDownstream?: string[];

  // OID 1730.
  @protectedField(#{why: "It decides whether a person has to approve a use."})
  @attr(#{
    kind: "single",
    what: "The approval the relationship requires: none, ciba, or webauthn. A child cannot weaken it."
  })
  stsDelegationApproval?: string;

  // OID 1804.
  @protectedField(#{why: "It decides who may approve what the agent asks for."})
  @attr(#{
    kind: "single",
    what: "The DN of the group whose members are asked to approve when the first approver is not available or does not answer in time. Absent, nobody else is asked. A child has none: its chain's first relationship says."
  })
  @link(#{to: "group", cardinality: "single", owns: false, what: "The backup approvers of what the agent asks for."})
  stsDelegationBackupApproverGroup?: string;

  // OID 1808.
  @protectedField(#{why: "It decides what needs an approval."})
  @attr(#{
    kind: "multi",
    what: "What one operation does under this relationship, as operation=class: read, reversible or consequential. It counts beside the realm's class, the agents' and those of the relationships above it, so it can only make an operation stricter."
  })
  stsDelegationOperationClass?: string[];

  // OID 1840.
  @protectedField(#{why: "It decides whether the agent may act with nobody present."})
  @attr(#{
    kind: "single",
    what: "Whether the agent may run on this relationship with nobody present: TRUE; FALSE where it once could and no longer may; or absent, where it never could. Only the agent's sponsor grants it. A child has it only where its parent does, and is not given it unless it says so."
  })
  stsDelegationUnattended?: DirectoryBoolean;

  // OID 1731.
  @protectedField(#{why: "A bound of when it may be used."})
  @attr(#{
    kind: "single",
    what: "The earliest instant the relationship may be used, or absent. A child cannot start earlier than the parent."
  })
  stsDelegationNotBefore?: string;
}
