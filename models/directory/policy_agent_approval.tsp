// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/policy_agent_approval.tsp
//
// THIS IS THE SOURCE of this object's table: `models/tools/generate.mjs`
// compiles it during the image build and `common/agent_approval_policy.ts`
// reads the result.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

@entry(#{
  id: "policy.agentApproval",
  source: "policy_kinds:agentApproval",
  container: "ou=agentApprovalPolicies",
  ownContainer: true,
  authored: true,
  objectClasses: #[
    #{
      name: "stsAgentApprovalPolicy",
      what: "This service's class for a standing-approval policy: whether a person may let an agent repeat what they approved, and how often. Named by the PROFILE (`cn=default`, or a named profile an agent names)."
    }
  ]
})
model PolicyAgentApproval {
  @attr(#{
    kind: "single",
    what: "OFF BY DEFAULT. On, a person who approves a transaction may let the agent repeat it, within the limits below. Off, every transaction asks, and a standing approval already given is not used.",
    field: #{key: "standing", type: "bool", dflt: false, label: "Standing approvals"}
  })
  stsAgentApprovalStanding?: boolean;
  @attr(#{
    kind: "single",
    what: "OFF BY DEFAULT. On, the person chooses for how many days and runs, up to the limits below. Off, they get exactly those limits.",
    field: #{key: "personChooses", type: "bool", dflt: false, label: "The person chooses the schedule"}
  })
  stsAgentApprovalPersonChooses?: boolean;
  @attr(#{
    kind: "single",
    what: "OFF BY DEFAULT. On, an administrator may shorten a standing approval. Nobody can lengthen one. An administrator can revoke one either way.",
    field: #{key: "administratorChooses", type: "bool", dflt: false, label: "An administrator may shorten the schedule"}
  })
  stsAgentApprovalAdministratorChooses?: boolean;
  @attr(#{
    kind: "single",
    what: "Counted from the day the person approved. Lowering it also ends the standing approvals already older than that.",
    field: #{key: "maxDays", type: "int", dflt: 90, min: 1, max: 366, unit: "days", label: "Longest standing approval"}
  })
  stsAgentApprovalMaxDays?: int32;
  @attr(#{
    kind: "single",
    what: "The transaction the person approved is the first run.",
    field: #{key: "maxRuns", type: "int", dflt: 100, min: 1, max: 1000, unit: "runs", label: "Most runs"}
  })
  stsAgentApprovalMaxRuns?: int32;
  @attr(#{
    kind: "single",
    what: "ON BY DEFAULT. A standing approval ends when a request under its delegation is refused for a reason not seen before. An administrator can restore it, and the same reason does not end it again.",
    field: #{key: "endOnNewError", type: "bool", dflt: true, label: "End on a new kind of error"}
  })
  stsAgentApprovalEndOnNewError?: boolean;
  @attr(#{
    kind: "single",
    what: "The risk level at which a standing approval ends. HIGH ends it at HIGH; MEDIUM ends it at MEDIUM or HIGH. An unknown level gives no run.",
    field: #{key: "endAtRisk", type: "enum", dflt: "HIGH", values: #["MEDIUM", "HIGH"], label: "End at this risk level"}
  })
  stsAgentApprovalEndAtRisk?: string;
  @attr(#{
    what: "What the profile is for, for the next person."
  })
  description?: (string)[];
}
