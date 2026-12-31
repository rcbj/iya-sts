// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/agent.tsp
//
// Written by hand (#3028). THIS IS THE SOURCE of the agent entry. An agent
// is not a person, an OAuth client, a service account or a device. It lives
// in its own container, the way an OpenID Federation entry does, and the
// register in common/agents.ts is what writes it.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

@entry(#{
  id: "agent",
  source: "./agents",
  container: "ou=agents",
  ownContainer: true,
  authored: true,
  section: "docs/v1.3.x/agents.md",
  note: "One entry per agent. An agent is not a person, a client, a service account or a device. The cn is a UUID this service assigns. A client id is never that id.",
  key: "cn",
  naming: #{
    attribute: "cn",
    what: "The agent id, a UUID this service assigns. A client id is never this."
  },
  objectClasses: #[
    #{
      name: "top",
      standard: true,
      what: "The abstract class every entry carries."
    },
    #{
      name: "stsAgent",
      where: "this service (#3028)",
      standard: false,
      what: "The agent: who owns it, who sponsors it, and the lifecycle this service records."
    }
  ]
})
model Agent {
  @protectedField(#{why: "It names the entry: the agent id, a UUID. A client id is never this."})
  @attr(#{
    kind: "single",
    what: "The agent id, a UUID this service assigns. A client id is never this."
  })
  cn?: string;

  @protectedField(#{why: "It decides who administers the agent."})
  @attr(#{
    kind: "single",
    what: "The DN of the one person who owns the agent. An agent does not own itself, and an application is not an owner."
  })
  @link(#{to: "person", cardinality: "single", owns: false, what: "The person who owns this agent."})
  owner?: string;

  @protectedField(#{why: "It decides who answers for the agent."})
  @attr(#{
    kind: "single",
    what: "The DN of the one person who sponsors the agent. The same person may also own it. A group, an application or an agent is not a sponsor."
  })
  @link(#{to: "person", cardinality: "single", owns: false, what: "The person who sponsors this agent."})
  stsAgentSponsor?: string;

  @protectedField(#{why: "It decides whether the agent may be used."})
  @attr(#{
    kind: "single",
    what: "The lifecycle this service stored: pending, active, suspended, restricted, quarantined, expired, revoked or terminated. What a reader sees is worked out from this, stsAgentValidFrom and stsAgentExpiresAt."
  })
  stsAgentLifecycle?: string;

  @protectedField(#{why: "The record of who changed the lifecycle, and why."})
  @attr(#{
    kind: "single",
    what: "The last lifecycle act, as one JSON value: at, actor, from, to, and reason when one was given."
  })
  stsAgentLifecycleChange?: DirectoryJson;

  @attr(#{
    kind: "single",
    what: "The name an administrator sees. Absent when none was given."
  })
  stsAgentDisplayName?: string;

  @attr(#{
    kind: "single",
    what: "What the agent is for. Absent when none was given."
  })
  stsAgentPurpose?: string;

  @protectedField(#{why: "The record of who created the agent."})
  @attr(#{
    kind: "single",
    what: "The subject of the token that created the agent. Not changed afterwards."
  })
  stsAgentCreatedBy?: string;

  @protectedField(#{why: "It decides how long the agent may be used."})
  @attr(#{
    kind: "single",
    what: "When the agent expires, as an ISO-8601 instant, or absent when it does not expire. The stored lifecycle stays what the last act wrote."
  })
  stsAgentExpiresAt?: string;

  @attr(#{
    kind: "single",
    what: "A note an administrator wrote. Absent when none was given."
  })
  description?: string;

  @attr(#{
    kind: "multi",
    what: "A capability the agent declares. It is a description, not a permission, and it is not a client id or a SPIFFE ID. Absent when none was declared."
  })
  stsAgentCapability?: string[];

  @protectedField(#{why: "It decides who administers the agent."})
  @attr(#{
    kind: "multi",
    what: "The DN of a person, or of a group whose members, may administer this agent: disable it, enable it, change its configuration in this realm, and restore a hold. An operator cannot change the owner, the sponsor, or the operators. Being an operator gives no right to approve what the agent asks for. Absent when the owner has named none."
  })
  @link(#{to: "person", cardinality: "multi", owns: false, what: "A person, or a group, who administers this agent."})
  stsAgentOperator?: string[];

  @protectedField(#{why: "It names the rule for a standing approval, a Security Administrator's to set."})
  @attr(#{
    kind: "single",
    what: "The name of the standing-approval policy that applies to this agent. Absent uses the realm default. A security administrator sets it. Naming a policy confers no authority."
  })
  stsAgentApprovalPolicy?: string;

  @protectedField(#{why: "It says what the agent counts as while nobody has assessed its risk, a Security Administrator's to set."})
  @attr(#{
    kind: "single",
    what: "What this agent counts as while nobody has assessed its risk: LOW, MEDIUM, HIGH, or refuse. Absent uses the realm's agents.unassessedRisk. Any other value refuses. A security administrator sets it."
  })
  stsAgentUnassessedRisk?: string;

  @protectedField(#{why: "It says that the agent is compromised, which only a Security Administrator takes back."})
  @attr(#{
    kind: "single",
    what: "TRUE while the agent is marked as compromised, which refuses it whatever a policy says. The service keeps the mark in its shared records too, and those decide while they are there; this value is what a start without them reads."
  })
  stsAgentCompromised?: string;

  @protectedField(#{why: "It says where the agent answers, so callers send it their tokens."})
  @attr(#{
    kind: "single",
    what: "The agent's A2A Agent Card, as canonical JSON without its signatures. The realm signs it when it is published (a2a/CLAUDE.md)."
  })
  stsAgentCard?: string;

  @protectedField(#{why: "It decides who is shown the agent's card."})
  @attr(#{
    kind: "single",
    what: "Who is shown the Agent Card: registry, a caller with an access token whom the access-control policy admits, or everybody. Absent, or anything else, is nobody."
  })
  stsAgentCardVisibility?: string;

  @protectedField(#{why: "What the agent's requests are checked with. Nobody changes or removes a value, and only the register adds one."})
  @attr(#{
    kind: "multi",
    what: "One version of a JSON Schema for the transactions the agent asks for, as one JSON value: operation, use, version, source, reason, at, by, digest and schema. No door writes it, whoever asks: a new version is registered beside the others."
  })
  stsAgentRequestSchema?: (DirectoryJson)[];

  @protectedField(#{why: "What this service's answers to the agent are checked with. Nobody changes or removes a value, and only the register adds one."})
  @attr(#{
    kind: "multi",
    what: "One version of a JSON Schema for what the agent is answered, as one JSON value of the same members as a request schema's. The use result is what a tool answers, which this service keeps and does not check."
  })
  stsAgentResponseSchema?: (DirectoryJson)[];

  @protectedField(#{why: "It decides when the agent may first be used."})
  @attr(#{
    kind: "single",
    what: "When the agent may first be used, as an ISO-8601 instant, or absent when it may be used at once. The stored lifecycle does not change when it passes."
  })
  stsAgentValidFrom?: string;

  @protectedField(#{why: "A statement the reports about the agent rest on."})
  @attr(#{
    kind: "single",
    what: "How far the agent works by itself: autonomous, semiAutonomous or supervised. A statement for reviews and reports, which no decision reads. Absent when nobody said."
  })
  stsAgentAutonomyLevel?: string;

  @protectedField(#{why: "It decides who has the rights of an owner who left."})
  @attr(#{
    kind: "single",
    what: "The DN of one person, not the owner, who has the owner's rights over the agent while the owner is disabled or gone, and none at any other time. Absent when none was named."
  })
  @link(#{to: "person", cardinality: "single", owns: false, what: "The person who stands in for this agent's owner."})
  stsAgentDeputy?: string;

  @protectedField(#{why: "It decides who may become the sponsor."})
  @attr(#{
    kind: "single",
    what: "The last request to take over from a sponsor who left, as one JSON value: id, from, to, at, state (open, accepted, declined or withdrawn) and answeredAt. Absent when nobody was asked."
  })
  stsAgentSponsorOffer?: DirectoryJson;

  @protectedField(#{why: "It decides what the agent may never do."})
  @attr(#{
    kind: "multi",
    what: "An operation this agent may never do, whatever its delegation allows and whoever approves. It counts beside the realm's list and never takes from it."
  })
  stsAgentForbiddenOperation?: string[];

  @protectedField(#{why: "It decides what the agent may never use."})
  @attr(#{
    kind: "multi",
    what: "A resource or an audience this agent may never use, or the start of one. It counts beside the realm's list and never takes from it."
  })
  stsAgentForbiddenResource?: string[];

  @protectedField(#{why: "It decides what the agent needs an approval for."})
  @attr(#{
    kind: "multi",
    what: "What one operation does when this agent asks for it, as operation=class: read, reversible or consequential. It counts beside the realm's class, so it can only make an operation stricter."
  })
  stsAgentOperationClass?: string[];

  @protectedField(#{why: "The record of who reviewed the agent, and when it is due again."})
  @attr(#{
    kind: "single",
    what: "The periodic review, as one JSON value: everyDays (0 for the realm's), due, told, and last (at, by, answer and note). Absent when none is due and none was made."
  })
  stsAgentReview?: DirectoryJson;

  @protectedField(#{why: "What the people of the agent rely on to stop it."})
  @attr(#{
    kind: "multi",
    what: "A condition under which the agent is to be stopped, for a person to read. This service checks none of it."
  })
  stsAgentPauseCondition?: string[];

  @protectedField(#{why: "It decides when the agent is stopped."})
  @attr(#{
    kind: "multi",
    what: "A condition this service checks and what follows from it, such as suspend:refusals=20/3600. One that cannot be read refuses the agent."
  })
  stsAgentPauseRule?: string[];

  @protectedField(#{why: "The record of whether the agent could be stopped."})
  @attr(#{
    kind: "single",
    what: "The last shutdown drill, as one JSON value: id, at, by, from (the lifecycle it had), state, longestMs, doors and completedAt. Absent when none was run."
  })
  stsAgentDrill?: DirectoryJson;

  @protectedField(#{why: "It decides whether the statistics count the agent."})
  @attr(#{
    kind: "single",
    what: "TRUE once this service has counted the agent in its statistics, so that it is counted once. Every entry this service writes carries it; one an LDAP client added gets it when the agent is first used."
  })
  stsAgentCounted?: string;

  @protectedField(#{why: "It decides which credentials are the agent."})
  @attr(#{
    kind: "single",
    what: "The credentials and the workload attestations, as one JSON value. A credential is a reference: an OAuth client id, a certificate fingerprint, a SPIFFE ID, or an outside workload's issuer and subject, with its status and its history. An attestation is a digest, the credential it names, and when it expires. Never a secret, and never the attestation bytes. Absent when the agent has none."
  })
  stsAgentCredential?: DirectoryJson;
}
