// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/api/agent_portal.tsp
//
// Approval tasks, notifications and agent hosts on the account API
// (#3028). The person is the access token's subject. main.tsp
// imports this file beside account.tsp. It reopens
// IyaSts.Api.Account. It does not declare @apiDocument again, and
// it does not edit account.tsp.

import "../lib/api_lib.tsp";
import "./common.tsp";

using IyaSts.ApiLib;
using IyaSts.Api.Common;

namespace IyaSts.Api.Account {

@js(#{`description`:"One page of a portal list."})
model AgentPortalPaging {
  `page`?: integer;
  `pages`?: integer;
  `per`?: integer;
  `total`?: integer;
}

model AgentPortalApprovalDetail {
  `name`: string;
  `value`: string;
  @js(#{`description`:"Whether the agent's schema for the operation says what this detail holds. One it does not name is only what the agent wrote."})
  `checked`: boolean;
}

@js(#{`description`:"What a person who approves this may let the agent repeat. Absent where the agent's policy allows none."})
model AgentPortalRepeat {
  @js(#{`description`:"The longest it may last, in days."})
  `days`: integer;
  @js(#{`description`:"The most runs, this one included."})
  `runs`: integer;
  @js(#{`description`:"Whether the person may choose fewer of either."})
  `choose`: boolean;
}

model AgentPortalStandingLimit {
  `name`: string;
  @js(#{`description`:"The same as `value`, a number no larger than it, or anything."})
  `limit`: "exact" | "up-to" | "any";
  `value`: string;
}

@js(#{`description`:"Something this person let an agent repeat, or that an agent may repeat for them."})
model AgentPortalStanding {
  `id`: string;
  `agentId`: string;
  `agentName`: string;
  `relationshipId`: string;
  `operation`: string;
  `resource`: string;
  `limits`: AgentPortalStandingLimit[];
  `scopes`: string[];
  `audiences`: string[];
  @js(#{`description`:"The region that holds it, where that is not the person's home. An answer names it. It means nothing to anybody else."})
  `region`?: string;
  `chosenBy`: string;
  @js(#{`description`:"The runs taken. The approved transaction itself is the first."})
  `runs`: integer;
  `maxRuns`: integer;
  `at`: string;
  `endsAt`: string;
}

model AgentPortalActor {
  `id`: string;
  @js(#{`description`:"The name it is registered under, or empty."})
  `name`: string;
}

@js(#{`description`:"One transaction an agent asks this person to approve."})
model AgentPortalApprovalRow {
  `id`?: string;
  @js(#{`description`:"The region that holds it, where that is not the person's home. An answer names it. It means nothing to anybody else."})
  `region`?: string;
  @js(#{`description`:"`approved` is an approval the agent has not used yet, which can be withdrawn."})
  `state`?: "pending" | "approved";
  @js(#{`description`:"The agents the request came through, from the register: the one that acts for the person first, and the one that asks last."})
  `agents`?: AgentPortalActor[];
  @js(#{`description`:"The agent that asks, which may be a gateway the acting agent went through."})
  `agentId`?: string;
  `agentName`?: string;
  @js(#{`description`:"The delegation the agent acts on."})
  `relationshipId`?: string;
  @js(#{`description`:"The agent's execution session."})
  `sessionId`?: string;
  @js(#{`description`:"Whom the agent acts for, as the delegation names them."})
  `subject`?: string;
  @js(#{`description`:"`webauthn` needs a passkey or a security key."})
  `approval`?: "ciba" | "webauthn";
  @js(#{`description`:"The agent's own id for the transaction."})
  `transactionId`?: string;
  @js(#{`description`:"What the agent wants to do."})
  `operation`?: string;
  @js(#{`description`:"What it wants to do it to."})
  `resource`?: string;
  @js(#{`description`:"What else the agent said about it, exactly as sent."})
  `details`?: AgentPortalApprovalDetail[];
  @js(#{`description`:"The `binding_message` of an agent that asked over CIBA, in its own words."})
  `message`?: string;
  @js(#{`description`:"Only a payment has a payee, an amount and a currency."})
  `payee`?: string;
  @js(#{`description`:"A decimal number as text, exactly as it is approved."})
  `amount`?: string;
  `currency`?: string;
  `scopes`?: string[];
  `audiences`?: string[];
  `risk`?: string;
  `repeat`?: AgentPortalRepeat;
  `answeredBy`?: string;
  `at`?: string;
  `expiresAt`?: string;
}

@js(#{`description`:"One thing the person was told about an agent."})
model AgentPortalNoticeRow {
  `id`: string;
  @js(#{`description`:"What happened."})
  `kind`: "hold-placed" | "hold-restored" | "agent-state" | "sponsor-asked" | "sponsor-missing" | "review-due";
  @js(#{`description`:"What it is about: the hold's id, the sponsorship request's, or the agent's."})
  `ref`: string;
  @js(#{`description`:"The notice, in the person's language."})
  `summary`: string;
  `at`: string;
}

@js(#{`description`:"One agent host as the portal draws it."})
model AgentPortalHost {
  `id`?: string;
  `displayName`?: string;
  `owners`?: string[];
  `operators`?: string[];
  `roles`?: string[];
  @js(#{`description`:"The host's own Agent Supervisors (#3523), as distinguished names, shown to its owners and operators. An administrator changes them. Empty is the realm's."})
  `supervisors`?: string[];
  `live`?: integer;
  `unique`?: integer;
  `role`?: "" | "owner" | "operator" | "both";
}

@js(#{`description`:"A region whose requests are not all in the list."})
model AgentPortalElsewhere {
  @js(#{`description`:"The region, for the query's `region`."})
  `region`: string;
  @js(#{`description`:"`silent`: it did not answer, so something may be missing. `withheld`: the realm's transfer rules let it say only how many there are. `more`: it holds more than were sent."})
  `reason`: "silent" | "withheld" | "more";
  @js(#{`description`:"How many requests wait there and are not in the list."})
  `waiting`: integer;
  @js(#{`description`:"How many standing approvals are there and are not in the list."})
  `standing`: integer;
  @js(#{`description`:"Whether the region's own page can be opened with `region`."})
  `view`: boolean;
}

model AgentPortalTaskList {
  `kind`?: "tasks";
  @js(#{`description`:"With the query's `region`: the one region this page is of."})
  `region`?: string;
  @js(#{`description`:"In a service of several regions: those whose requests are not all here."})
  `elsewhere`?: AgentPortalElsewhere[];
  `rows`?: AgentPortalApprovalRow[];
  @js(#{`description`:"How many requests wait for an answer. A request that was approved and is not used yet is listed and is not counted."})
  `waiting`?: integer;
  `paging`?: AgentPortalPaging;
  @js(#{`description`:"The standing approvals that are still good, newest first, at most fifty."})
  `standing`?: AgentPortalStanding[];
  @js(#{`description`:"How many there are."})
  `standingTotal`?: integer;
}

model AgentPortalNoticeList {
  `kind`: "notices";
  `rows`: AgentPortalNoticeRow[];
  `paging`: AgentPortalPaging;
}

model AgentPortalHostList {
  `kind`?: "hosts";
  `rows`?: AgentPortalHost[];
  `paging`?: AgentPortalPaging;
}

model AgentPortalHostPage {
  `kind`?: "host";
  `host`?: AgentPortalHost | null;
  `role`?: "" | "owner" | "operator" | "both";
}

model AgentPortalHostSaved {
  `stepUp`?: WithAcrValuesPromptMaxAge;
  `ok`: boolean;
  `message`?: string;
  `view`?: AgentPortalHostPage;
}

@js(#{`description`:"One change to a delegation."})
model AgentPortalDelegationChange {
  `at`: string;
  `act`: string;
  `from`: string;
  `to`: string;
  @js(#{`description`:"Whether you made it on the portal. Who made one that is not yours is not said."})
  `yours`: boolean;
}

@js(#{`description`:"One of your delegations to an agent, or one the agent passed on."})
model AgentPortalDelegation {
  @js(#{`description`:"What the scopes allow, as the applications that define them say it. A scope that none defines is there as it is."})
  `allows`: string[];
  @js(#{`description`:"The names of the applications the audiences are of. An audience that is none's is there as it is."})
  `places`: string[];
  `id`: string;
  @js(#{`description`:"The agent that receives it, as `urn:uuid:` and its id."})
  `agent`: string;
  @js(#{`description`:"The agent's registered name, or empty."})
  `agentName`: string;
  @js(#{`description`:"The status now. A delegation past its expiry is expired."})
  `status`: "active" | "suspended" | "expired" | "revoked";
  `scopes`: string[];
  `audiences`: string[];
  `resources`: string[];
  `operations`: string[];
  @js(#{`description`:"The agents it may be passed to."})
  `delegates`: string[];
  @js(#{`description`:"The same agents by their registered names, in the same order. One without a name is there by its id."})
  `delegateNames`: string[];
  @js(#{`description`:"How many hops it covers, including itself."})
  `depth`: integer;
  `approval`: "none" | "ciba" | "webauthn";
  @js(#{`description`:"The group asked to approve when you cannot or do not answer in time, by distinguished name, or empty."})
  `backupApproverGroup`: string;
  @js(#{`description`:"What an operation does under this delegation, as `operation=class`. It can only make an operation stricter than the realm does."})
  `operationClasses`: string[];
  @js(#{`description`:"Whether the agent may run on it with nobody present."})
  `unattended`: boolean;
  `expiresAt`: string;
  @js(#{`description`:"When it may first be used, or empty."})
  `notBefore`: string;
  @js(#{`description`:"Whether you may resume it: it is suspended, and you suspended it."})
  `mayResume`: boolean;
  `history`: AgentPortalDelegationChange[];
  @js(#{`description`:"On one that was passed on, the agent that passed it on."})
  `by`?: string;
  @js(#{`description`:"That agent's registered name, or empty."})
  `byName`?: string;
}

@js(#{`minLength`:1,`maxLength`:1024,`pattern`:"^[^\\s,]+$"})
@hoisted scalar AgentPortalDelegationWord extends string;

@js(#{`minimum`:1,`maximum`:365})
@hoisted scalar AgentPortalDelegationDays extends integer;

model AgentPortalDelegationList {
  `kind`: "delegations";
  `rows`: AgentPortalDelegation[];
  @js(#{`description`:"The most agents in a row this realm lets a person allow in one delegation (`agents.personDelegationDepth`)."})
  `depthLimit`: integer;
  @js(#{`description`:"The active agents you can pick by name: those you own, stand in for or operate, and those you delegated to."})
  `agents`: { `id`: string; `name`: string; `purpose`: string }[];
  @js(#{`description`:"What you can let the agent named by `agent` do, from what the administrators of this realm set up. Null when none is named, or no active agent has that id."})
  `offer`: AgentPortalDelegationOffer | null;
  `paging`: AgentPortalPaging;
}

@js(#{`description`:"What a person can let one agent do. It decides nothing: a grant is checked again."})
model AgentPortalDelegationOffer {
  `agent`: string;
  `name`: string;
  `purpose`: string;
  @js(#{`description`:"Whether you are the agent's sponsor, who alone may let it run with nobody present."})
  `sponsored`: boolean;
  @js(#{`description`:"The permissions its client may ask for, one for each name. `scopes` is what a grant names, one at each application of `at`; `held` is whether you may do it yourself."})
  `permissions`: {
    `name`: string;
    `description`: string;
    @js(#{`description`:"The description in other languages."})
    `descriptions`: { `tag`: string; `text`: string }[];
    `scopes`: string[];
    `at`: string[];
    `held`: boolean;
  }[];
  @js(#{`description`:"The applications it passes through that define no permission."})
  `through`: string[];
  @js(#{`description`:"The agents it works through, from `appAllowedToDelegateTo` of its client. A grant names them in `delegates`."})
  `agents`: { `id`: string; `name`: string; `purpose`: string }[];
  @js(#{`description`:"The realm's operations. `asks` is whether its rules have you approve each use, or null when that could not be learned."})
  `operations`: { `name`: string; `class`: "read" | "reversible" | "consequential"; `asks`: boolean | null }[];
  @js(#{`description`:"Groups you are in, which can be asked in your place."})
  `groups`: { `cn`: string; `dn`: string }[];
  @js(#{`description`:"The group your newest delegation that names one has asked in your place, by distinguished name, or empty. The form starts with it."})
  `backupGroup`: string;
}

model AgentPortalDelegationPage {
  `kind`: "delegation";
  @js(#{`description`:"The delegation, or null when no id was named."})
  `delegation`: AgentPortalDelegation | null;
  @js(#{`description`:"The delegation's operations that this realm's rules have you approve each time, whatever the delegation says. Empty where none is known to; another delegation of the chain can still ask."})
  `approvedEachTime`: string[];
  @js(#{`description`:"What the agent passed on, and what was passed on from there: at most twenty."})
  `onward`: AgentPortalDelegation[];
  @js(#{`description`:"Whether there are more than `onward` holds."})
  `onwardMore`: boolean;
}

model AgentPortalDelegationGranted {
  `ok`: boolean;
  @js(#{`description`:"The new delegation's id."})
  `id`: string;
  `message`: string;
  @js(#{`description`:"The portal page that lists it."})
  `go`: string;
}

model AgentPortalDelegationChanged {
  `ok`: boolean;
  `message`: string;
  `view`: AgentPortalDelegationPage;
}

@js(#{`description`:"One request to take over as an agent's sponsor."})
model AgentPortalSponsorship {
  @js(#{`description`:"The request's id."})
  `id`: string;
  @js(#{`description`:"The agent's id."})
  `agent`: string;
  `agentName`: string;
  `purpose`: string;
  @js(#{`description`:"The username of the sponsor who left."})
  `from`: string;
  `at`: string;
}

@js(#{`description`:"One agent the person is the deputy of."})
model AgentPortalDeputyship {
  `agent`: string;
  `agentName`: string;
  `lifecycle`: string;
  @js(#{`description`:"The owner's name in the directory."})
  `owner`: string;
  @js(#{`description`:"What the directory says of the owner. It is not an answer to what the deputy may do."})
  `ownerState`: "active" | "disabled" | "gone" | "unknown";
}

model AgentPortalSponsorshipList {
  `kind`: "sponsorships";
  @js(#{`description`:"Whether you are the person who signs the accountability record of the realm's agents."})
  `accountable`: boolean;
  `rows`: AgentPortalSponsorship[];
  `paging`: AgentPortalPaging;
  `deputies`: AgentPortalDeputyship[];
  `deputyPaging`: AgentPortalPaging;
}

model AgentPortalAccountability {
  `kind`: "accountability";
  ...AgentAccountabilityBody;
  `paging`: AgentPortalPaging;
}

model AgentPortalAccountabilitySigned {
  `ok`: boolean;
  `message`: string;
  `view`: AgentPortalAccountability;
}

model AgentPortalSponsorshipAnswered {
  `ok`: boolean;
  `message`: string;
  `view`: AgentPortalSponsorshipList;
}

model AgentPortalAnswered {
  `ok`: boolean;
  `message`: string;
  @js(#{`description`:"Only where `endSession` was asked: whether the execution session has ended. False means that it may still be running."})
  `sessionEnded`?: boolean;
}

@endpoint("/account-api/agent-approvals",
  "get",
  #{
    `operationId`:"getAgentApprovalTasks",
    `tags`:#["Approval tasks"],
    `summary`:"Approval tasks waiting for you",
    `description`:"One page (`paging`, moved by `page`) of the transactions agents have asked the access token's subject to approve: the agent, the delegation, the session, the operation, the resource, its details, the payee and the amount of a payment, and what the token would allow. Twenty rows. The query does not name a person.\n\nIn a service of several regions the list holds what waits in every region that answers and may say so. `elsewhere` names the others: say that something may be missing where the reason is `silent`. `region` asks for one region's own page.\n\nThe door of the portal's `GET /portal/agent-approvals`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      },
      #{
        `name`:"region",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"One region's own page, by the `region` of an `elsewhere` entry."
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"Who approves could not be read, so nothing is listed. Try again after `Retry-After`. Or the region asked for did not answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-approvals"
  })
op getAgentApprovalTasks(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
  @js(#{`maxLength`:64}) `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalTaskList,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/agent-approvals",
  "post",
  #{
    `operationId`:"answerAgentApproval",
    `tags`:#["Approval tasks"],
    `summary`:"Approves or denies one agent transaction, or revokes a standing approval",
    `description`:"`id` is a request from the list. `approve` needs a recent sign-in, and one with a passkey or a security key where the delegation asks for it; otherwise the answer is 403 with `stepUp`. `deny` needs neither, and on a request that was approved and not used it withdraws the approval, with whatever was let repeat by it. With `endSession` a denial also ends the execution session the request was made in: its tokens stop working, and the delegation and its other sessions stay. The denial stands even where the session could not be ended, and `sessionEnded` says which. `standing` on an `approve` lets the agent repeat the same activity, where the request's `repeat` offers it: every detail stays fixed unless `limits` says otherwise. `revoke` takes the id of a standing approval and needs no recent sign-in. The first answer counts, and an agent's own token is refused. `region` is the row's own, for one another region holds: the answer is sent there once. A 503 says that nothing was recorded, or that the region did not say whether it was: read the list again before you answer again.\n\nThe door of the portal's `POST /portal/agent-approvals`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"Recorded.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, no such request waits for this person, or it was answered or has ended.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is an agent's, or does not carry `account:manage`, or the approval needs a stronger or more recent sign-in, which `stepUp` names.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"With `Retry-After`: whether the request had already been answered, who approves or what the delegation asks for could not be read, so nothing was recorded; try again. Without it: the region that holds the request could not be reached, or did not say what became of the answer; read the list again.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-approvals",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"deny",`id`:"no-such-request"}}}
    }
  })
op answerAgentApproval(
  `requestBody/content/application~1json/schema`: {
    `action`: "approve" | "deny" | "revoke";
    @js(#{`description`:"The request's id, or the standing approval's.",`maxLength`:64})
    `id`: string;
    @js(#{`description`:"The `region` of the row, where it has one.",`maxLength`:64})
    `region`?: string;
    @js(#{`description`:"With `deny`: end the request's execution session too."})
    `endSession`?: "yes";
    @js(#{`description`:"With `approve`: let the agent repeat it."})
    `standing`?: "yes";
    @js(#{`description`:"For how many days, where the person may choose. Left out, the policy's.",`maxLength`:8})
    `days`?: string;
    @js(#{`description`:"How many runs, this one included, where the person may choose. Left out, the policy's.",`maxLength`:8})
    `runs`?: string;
    @js(#{`description`:"What a run may say for a detail: `exact:`, `up-to:` or `any:` and its name. A payment's payee and currency stay fixed, and its amount is a ceiling unless it is made exact."})
    `limits`?: string | string[];
  },
  `responses/200/content/application~1json/schema`: AgentPortalAnswered,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `messages`?: RefusalMessages;
    `error`?: string;
    `stepUp`?: WithAcrValuesPromptMaxAge
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-notifications",
  "get",
  #{
    `operationId`:"getAgentNotifications",
    `tags`:#["Notifications"],
    `summary`:"Notifications for you",
    `description`:"One page (`paging`, moved by `page`) of what the access token's subject was told about their agents, the newest first. A person keeps the newest 200, for 90 days. Twenty rows, the same size as Resources I own. The query does not name a person.\n\nThe door of the portal's `GET /portal/agent-notifications`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-notifications"
  })
op getAgentNotifications(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalNoticeList,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-hosts",
  "get",
  #{
    `operationId`:"getAgentHosts",
    `tags`:#["Agent hosts"],
    `summary`:"Agent hosts you own or operate",
    `description`:"One page (`paging`, moved by `page`) of the agent hosts whose owner or operator distinguished names are your entry or a group you are in. Twenty rows. The query does not name a person.\n\nThe door of the portal's `GET /portal/agent-hosts`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-hosts"
  })
op getAgentHosts(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalHostList,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-hosts/host",
  "get",
  #{
    `operationId`:"getAgentHost",
    `tags`:#["Agent hosts"],
    `summary`:"One agent host you own or operate",
    `description`:"The host `id` names, when an owner or operator distinguished name on that record is your entry or a group you are in. No id is an empty page. The id is not a username.\n\nThe door of the portal's `GET /portal/agent-hosts/host`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The host id from the list.",
        `example`:"no-such-host"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The host, or an empty page when no id was named.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such host, or one this person does not own or operate.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-hosts/host"
  })
op getAgentHost(
  @js(#{`maxLength`:256}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalHostPage,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-delegations/groups",
  "get",
  #{
    `operationId`:"findAgentApproverGroups",
    `tags`:#["Agent delegations"],
    `summary`:"Finds groups that can be asked in your place, by part of their name",
    `description`:"The groups of this realm whose name contains `q`, at least three characters, for whoever may delegate to an agent. At most ten, by name; `more` says that more matched. The groups that hold the console's roles are left out, and cannot be named in a grant. `dn` is what `backupApproverGroup` of a grant takes.",
    `parameters`:#[
      #{
        `name`:"q",
        `in`:"query",
        `required`:true,
        `schema`:null,
        `description`:"Part of a group's name (`cn`), at least three characters.",
        `example`:"pay"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Fewer than three characters (STS-PORTAL-0620).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or this realm's policy does not let you delegate to agents.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many searches in the window (STS-PORTAL-0621, or the rate limiter's own code).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The directory could not answer (STS-PORTAL-0622).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-delegations/groups"
  })
op `findAgentApproverGroups`(@js(#{`maxLength`:256}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: {
    `query`?: string;
    @js(#{`description`:"At most ten."}) `groups`?: { `cn`: string; `dn`: string }[];
    `more`?: boolean
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/agent-people",
  "get",
  #{
    `operationId`:"findAgentPeople",
    `tags`:#["Agent hosts"],
    `summary`:"Finds people for a form about agents, by part of their username",
    `description`:"The people of this realm whose username contains `q`, at least three characters, for whoever owns an agent host or is an Agent Supervisor, of the realm or of a host. It finds the same people as `findDelegateCandidates`, at most ten, and `more` says that more matched. It works whether or not delegation between people is on.",
    `parameters`:#[
      #{
        `name`:"q",
        `in`:"query",
        `required`:true,
        `schema`:null,
        `description`:"Part of a username (`uid`), at least three characters. Matched as a contains against the RDN value of the people in this realm's `ou=users`.",
        `example`:"nob"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Fewer than three characters (STS-PORTAL-0620).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the person owns no agent host and is no Agent Supervisor (STS-AGENT-0874).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many searches in the window (STS-PORTAL-0621, or the rate limiter's own code).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The directory could not answer (STS-PORTAL-0622).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-people"
  })
op `findAgentPeople`(@js(#{`maxLength`:256}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: {
    `query`?: string;
    @js(#{`description`:"At most ten."}) `people`?: ({`uid`?: string; `cn`?: string; `dn`?: string})[];
    `more`?: boolean
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/agent-hosts/host",
  "post",
  #{
    `operationId`:"updateAgentHost",
    `tags`:#["Agent hosts"],
    `summary`:"Change owners, operators or roles of a host",
    `description`:"The signed-in person is the subject. An owner sends `owners`, `operators` or `roles` as distinguished names and role names. `addOwner` appends one owner. An operator cannot send `operators`. The last owner cannot be removed. `enabled`, `policy` and `standing` are refused. The body does not name the caller.\n\nThe door of the portal's `POST /portal/agent-hosts/host`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"Saved.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The change is not this person's, or a security-administrator policy was named.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such host, or one this person does not own or operate.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-hosts/host",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`id`:"no-such-host",`addOwner`:"uid=alice,ou=users,dc=example,dc=com"}}}
    }
  })
op updateAgentHost(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The host id.",`maxLength`:256})
    `id`: string;
    @js(#{`description`:"Replacement owners, one DN or one a line."})
    `owners`?: StringOrString;
    @js(#{`description`:"Replacement operators. An operator cannot send this."})
    `operators`?: StringOrString;
    @js(#{`description`:"Replacement role names."})
    `roles`?: StringOrString;
    @js(#{`description`:"One owner DN to append.",`maxLength`:1024})
    `addOwner`?: string;
    @js(#{`description`:"Refused. A security administrator sets this."})
    `enabled`?: boolean;
    @js(#{`description`:"Refused. A security administrator sets this."})
    `policy`?: string;
    @js(#{`description`:"Refused. A security administrator sets this."})
    `standing`?: boolean;
  },
  `responses/200/content/application~1json/schema`: AgentPortalHostSaved,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-delegations",
  "get",
  #{
    `operationId`:"getOwnAgentDelegations",
    `tags`:#["Agent delegations"],
    `summary`:"What you have delegated to agents",
    `description`:"One page (`paging`, moved by `page`) of the delegations whose delegator is the access token's subject, live ones first. Twenty rows. The query does not name a person.\n\nThe door of the portal's `GET /portal/agent-delegations`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      },
      #{
        `name`:"agent",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"An agent's id, for what you can let it do.",
        `example`:"00000000-0000-4000-8000-000000000000"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, the access policy refused the person, or the caller is not a person of this realm.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The delegations could not be read or stored.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-delegations"
  })
op getOwnAgentDelegations(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
  @js(#{`maxLength`:64}) `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalDelegationList,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/agent-delegations",
  "post",
  #{
    `operationId`:"grantOwnAgentDelegation",
    `tags`:#["Agent delegations"],
    `summary`:"Delegate to an agent",
    `description`:"Lets one agent act for you, within the limits named here. You are the delegator and the sponsor: the body cannot name either, and a field it does not list is refused. A scope you do not hold now is refused, and one you lose later stops being passed on. A delegation is not a token.\n\nThe door of the portal's `POST /portal/agent-delegations`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"Delegated.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, the access policy refused the person, or the caller is not a person of this realm. Or a delegation needs a more recent sign-in, which `stepUp` names.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The delegations could not be read or stored.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-delegations",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`agent`:"00000000-0000-4000-8000-000000000000",`scopes`:#["payroll.read"],`audiences`:#["https://payroll.example.com"],`expiresInDays`:30}}}
    }
  })
op grantOwnAgentDelegation(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The agent, by its id, with or without `urn:uuid:`.",`maxLength`:64})
    `agent`: string;
    @js(#{`description`:"The scopes it may use. Each is one you hold now.",`maxItems`:64})
    `scopes`: AgentPortalDelegationWord[];
    @js(#{`description`:"The audiences it may use them at. Any other is refused. Left out or empty, those of the applications that define the scopes, and of the ones its client passes through.",`maxItems`:64})
    `audiences`?: AgentPortalDelegationWord[];
    @js(#{`description`:"The resources it may name. Left out or empty, the audiences.",`maxItems`:64})
    `resources`?: AgentPortalDelegationWord[];
    @js(#{`description`:"The operations it may ask for, at least one.",`maxItems`:64})
    `operations`?: AgentPortalDelegationWord[];
    @js(#{`description`:"Agents it may pass this to, by id. One may be named before it is registered, and nothing can be passed to it until it is. Left out or empty, nobody.",`maxItems`:64})
    `delegates`?: AgentPortalDelegationWord[];
    @js(#{`description`:"How many agents may act one after another, the first one included. Left out, 1, or 2 when `delegates` names any. More than the list's `depthLimit` is refused with 403.",`minimum`:1,`maximum`:64})
    `depth`?: integer;
    @js(#{`description`:"Days until it expires. A delegation always expires."})
    `expiresInDays`: AgentPortalDelegationDays;
    @js(#{`description`:"Whether you are asked at each use: `none`, `ciba` or `webauthn`. Left out, none."})
    `approval`?: "none" | "ciba" | "webauthn";
    @js(#{`description`:"A group whose members with an email address are asked when you are not available, or have not answered in half of the time. A name or a distinguished name. Left out, nobody else is asked.",`maxLength`:1024})
    `backupApproverGroup`?: string;
    @js(#{`description`:"What an operation does, each `operation=class`, where the class is `read`, `reversible` or `consequential`. It can only make an operation stricter than the realm does.",`maxItems`:64})
    `operationClasses`?: AgentPortalDelegationWord[];
    @js(#{`description`:"Whether the agent may run with nobody present. Only the agent's sponsor may say so. Left out, it may not."})
    `unattended`?: boolean;
  },
  `responses/200/content/application~1json/schema`: AgentPortalDelegationGranted,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: AccountStepUpRefusal,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-delegations/delegation",
  "get",
  #{
    `operationId`:"getOwnAgentDelegation",
    `tags`:#["Agent delegations"],
    `summary`:"One of your delegations",
    `description`:"The delegation `id` names, when you are its delegator, with its history and what the agent passed on. Somebody else's is answered as one that does not exist. No id is an empty page.\n\nThe door of the portal's `GET /portal/agent-delegations/delegation`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The delegation id from the list.",
        `example`:"no-such-delegation"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The delegation, or an empty page when no id was named.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, the access policy refused the person, or the caller is not a person of this realm.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such delegation, or it is somebody else's.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The delegations could not be read or stored.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-delegations/delegation"
  })
op getOwnAgentDelegation(
  @js(#{`maxLength`:128}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalDelegationPage,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/agent-delegations/delegation",
  "post",
  #{
    `operationId`:"actOnOwnAgentDelegation",
    `tags`:#["Agent delegations"],
    `summary`:"Suspend, resume or revoke one of your delegations",
    `description`:"Changes the delegation `id` names, when you are its delegator. `suspend` stops it until it is resumed. `resume` is refused where you did not suspend it: an administrator resumes that. `revoke` is final, and revokes what the agent passed on.\n\nThe door of the portal's `POST /portal/agent-delegations/delegation`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"Changed.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, the access policy refused the person, or the delegation is not yours to resume. Or a resume needs a more recent sign-in, which `stepUp` names.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such delegation, or it is somebody else's.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The delegations could not be read or stored.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-delegations/delegation",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`id`:"no-such-delegation",`action`:"suspend"}}}
    }
  })
op actOnOwnAgentDelegation(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The delegation id.",`maxLength`:128})
    `id`: string;
    `action`: "suspend" | "resume" | "revoke";
  },
  `responses/200/content/application~1json/schema`: AgentPortalDelegationChanged,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: AccountStepUpRefusal,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@js(#{`description`:"What waits for a supervisor, by kind."})
model AgentSupervisionWaiting {
  `show`: "quarantined" | "held" | "overdue" | "suspended";
  `count`: integer;
}

@js(#{`description`:"What of an agent is still suspended although the agent itself is not. Resuming the agent brings back neither. Empty for an agent that is itself stopped."})
model AgentStillSuspended {
  `credentials`: AgentSuspendedCredential[];
  @js(#{`description`:"How many of the live delegations to it are suspended."})
  `delegations`: integer;
  @js(#{`description`:"The agents it passed a delegation on to that is still suspended. Each is resumed on that agent's page."})
  `passedOn`: AgentSuspendedPassedOn[];
}

model AgentSuspendedPassedOn {
  `id`: string;
  `name`: string;
}

@js(#{`description`:"A suspended credential. An administrator, or the owner or an operator of the agent, activates it."})
model AgentSuspendedCredential {
  `id`: string;
  `ref`: string;
  @js(#{`description`:"Who suspended it. Empty for this service."})
  `by`: string;
  `at`: string;
}

@js(#{`description`:"An agent, or a hold on one person at one agent host."})
model AgentSupervisionRow {
  `kind`: "agent" | "hold";
  `id`: string;
  @js(#{`description`:"The agent's name, or the person who is held."})
  `name`: string;
  `state`: string;
  @js(#{`description`:"Who brought it into that state. Empty for this service."})
  `by`: string;
  `at`: string;
  `reason`: string;
  `owner`?: string;
  `sponsor`?: string;
  @js(#{`description`:"When the agent's next review is due, or empty."})
  `reviewDue`?: string;
  @js(#{`description`:"The state this answer shows. An act sends it back, and is refused where the state is another by then."})
  `seen`?: string;
  `purpose`?: string;
  `host`?: string;
  `hostName`?: string;
  @js(#{`description`:"Whether the access-control policy would let this person lift the hold now."})
  `mayRestore`?: boolean;
  `stillSuspended`?: AgentStillSuspended;
}

model AgentSupervisionView {
  `kind`: "supervision";
  @js(#{`description`:"Which rows these are: a kind that waits, or `found`."})
  `show`: string;
  `find`: string;
  `waiting`: AgentSupervisionWaiting[];
  `rows`: AgentSupervisionRow[];
  `paging`: AgentPortalPaging;
}

@js(#{`description`:"What the access-control policy would let this person do to the agent now."})
model AgentSupervisionMay {
  `suspend`: boolean;
  `resume`: boolean;
  `quarantine`: boolean;
  `releaseQuarantine`: boolean;
  `review`: boolean;
}

model AgentSupervisionDelegation {
  `id`: string;
  `delegator`: string;
  `status`: string;
  `operations`: string[];
  `audiences`: string[];
  `seen`: string;
  `maySuspend`: boolean;
  `mayResume`: boolean;
  @js(#{`description`:"Who can resume a suspended delegation now: `you`; `delegator`, who suspended it; `sponsor`, when it first needs a sponsor who can still sign in; `another`, another supervisor or an administrator. Empty where it is not suspended."})
  `resumedBy`: string;
}

model AgentSupervisionHost {
  `id`: string;
  `name`: string;
  @js(#{`description`:"Whether this person may place a hold at the host now."})
  `mayPlace`: boolean;
}

model AgentSupervisionAgent {
  `kind`: "agent";
  `agent`: AgentSupervisionRow;
  `may`: AgentSupervisionMay;
  @js(#{`description`:"Whether the person owns, operates, sponsors or stands in for the agent. A supervisor lifts nothing on what is theirs."})
  `own`: boolean;
  `delegations`: AgentSupervisionDelegation[];
  @js(#{`description`:"How many live delegations the agent has. `delegations` holds the first 200, and an agent with more is not reviewed here."})
  `delegationsTotal`: integer;
  `hosts`: AgentSupervisionHost[];
}

model AgentSupervisionDone {
  `ok`: boolean;
  `message`: string;
}

@js(#{`description`:"Somebody else was first. Nothing was done."})
model AgentSupervisionChanged {
  `ok`: boolean;
  `errors`: string[];
  `error`?: string;
  `error_description`?: string;
  `changed`?: {
    `state`: string;
    `by`: string;
    `at`: string;
  };
}

@endpoint("/account-api/agent-supervision",
  "get",
  #{
    `operationId`:"getAgentSupervision",
    `tags`:#["Agent supervision"],
    `summary`:"What waits for an Agent Supervisor",
    `description`:"For a person in the realm's group of Agent Supervisors. Counts what waits (`waiting`), and answers one page of one kind of it: `show`, or the first kind that has any. `find` answers the agents of a person, or one agent by its id, instead.\n\nThe door of the portal's `GET /portal/agent-supervision`.",
    `parameters`:#[
      #{
        `name`:"show",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"`quarantined`, `held`, `overdue` or `suspended`.",
        `example`:"held"
      },
      #{
        `name`:"find",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A username, or an agent's id.",
        `example`:"ada"
      },
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The agents could not be read. Nothing was done.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-supervision"
  })
op getAgentSupervision(
  @js(#{`maxLength`:256}) `parameters/0/schema`: string,
  @js(#{`maxLength`:256}) `parameters/1/schema`: string,
  @js(#{`maxLength`:16}) `parameters/2/schema`: string,
  `responses/200/content/application~1json/schema`: AgentSupervisionView,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-supervision/agent",
  "get",
  #{
    `operationId`:"getSupervisedAgent",
    `tags`:#["Agent supervision"],
    `summary`:"One agent, for an Agent Supervisor",
    `description`:"The agent, its live delegations, the agent hosts it runs on or would run on again once a suspended credential is activated, and what the person may do to each now.\n\nThe door of the portal's `GET /portal/agent-supervision/agent`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"query",
        `required`:true,
        `schema`:null,
        `description`:"The agent's id.",
        `example`:"no-such-agent"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No agent has that id.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The agents could not be read. Nothing was done.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-supervision/agent"
  })
op getSupervisedAgent(
  @js(#{`maxLength`:256}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentSupervisionAgent,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/agent-supervision",
  "post",
  #{
    `operationId`:"superviseAgent",
    `tags`:#["Agent supervision"],
    `summary`:"One act of an Agent Supervisor",
    `description`:"Suspends or resumes an agent or a delegation, quarantines or releases an agent, reviews one, or places or lifts a hold. The access-control policy decides each. A supervisor does not resume, release, review or lift what is their own. Each act names the supervisor in the audit log.\n\nThe door of the portal's `POST /portal/agent-supervision`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person. Or an act that lets the agent work again needs a more recent sign-in, which `stepUp` names.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such agent, delegation or hold.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"Somebody else changed it first, or is changing it now. Nothing was done.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The agents could not be read. Nothing was done.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-supervision",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`on`:"agent",`act`:"suspend",`id`:"no-such-agent",`seen`:"active@"}}}
    }
  })
op superviseAgent(
  `requestBody/content/application~1json/schema`: {
    `on`: "agent" | "delegation" | "hold";
    `act`: "suspend" | "resume" | "quarantine" | "releaseQuarantine" | "review" | "place" | "restore";
    @js(#{`description`:"The agent, the delegation, or the hold that is lifted.",`maxLength`:128})
    `id`?: string;
    @js(#{`description`:"The `seen` of the row the act is made on.",`maxLength`:128})
    `seen`?: string;
    @js(#{`description`:"The person a hold is placed on.",`maxLength`:256})
    `person`?: string;
    @js(#{`description`:"The agent host a hold is placed at.",`maxLength`:128})
    `host`?: string;
    @js(#{`maxLength`:1024})
    `reason`?: string;
    @js(#{`description`:"A review's answer about the agent."})
    `answer`?: "confirm" | "narrow" | "end";
    @js(#{`description`:"A review's answer about each live delegation: `confirm:` or `end:` and its id."})
    `delegations`?: string | string[];
  },
  `responses/200/content/application~1json/schema`: AgentSupervisionDone,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: AccountStepUpRefusal,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/409/content/application~1json/schema`: AgentSupervisionChanged,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-sponsorships",
  "get",
  #{
    `operationId`:"getOwnAgentSponsorships",
    `tags`:#["Agent sponsorships"],
    `summary`:"Agents you are asked to sponsor, and those you are the deputy of",
    `description`:"The open requests to take over from a sponsor who left (`rows`, moved by `page`), and the agents whose owner the access token's subject stands in for (`deputies`, moved by `deputyPage`). Twenty of each. The query does not name a person.\n\nThe door of the portal's `GET /portal/agent-sponsorships`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      },
      #{
        `name`:"deputyPage",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page of `deputies`, from 1.",
        `example`:"1"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-sponsorships"
  })
op getOwnAgentSponsorships(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
  @js(#{`maxLength`:32}) `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalSponsorshipList,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/agent-sponsorships",
  "post",
  #{
    `operationId`:"answerAgentSponsorship",
    `tags`:#["Agent sponsorships"],
    `summary`:"Accept or decline to sponsor an agent",
    `description`:"Answers the request `id` names, when it was made to you and is open. `accept` makes you the sponsor of the agent, and of each of its delegations that names the sponsor who left. It resumes nothing. A request is answered once.\n\nThe door of the portal's `POST /portal/agent-sponsorships`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"Answered.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the access policy refused the person. Or an acceptance needs a more recent sign-in, which `stepUp` names.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No open request of yours has that id.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer could not be stored. The request is still open.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-sponsorships",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`id`:"no-such-request",`action`:"decline"}}}
    }
  })
op answerAgentSponsorship(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The request's id.",`maxLength`:128})
    `id`: string;
    `action`: "accept" | "decline";
  },
  `responses/200/content/application~1json/schema`: AgentPortalSponsorshipAnswered,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: AccountStepUpRefusal,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@endpoint("/account-api/agent-sponsorships/record",
  "get",
  #{
    `operationId`:"getAgentAccountabilityRecord",
    `tags`:#["Agent sponsorships"],
    `summary`:"The accountability record of the realm's agents",
    `description`:"For the person `agents.accountablePerson` names, and nobody else: one page of the agents with who answers for each, what it reaches and how it is stopped, whether each row is still what was signed, and the comparison of the whole. Twenty-five agents.\n\nThe door of the portal's `GET /portal/agent-sponsorships/record`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page, from 1.",
        `example`:"1"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the person is not the one the realm names.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-sponsorships/record"
  })
op getAgentAccountabilityRecord(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentPortalAccountability,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/agent-sponsorships/record",
  "post",
  #{
    `operationId`:"signAgentAccountabilityRecord",
    `tags`:#["Agent sponsorships"],
    `summary`:"Sign the accountability record",
    `description`:"Signs the record whose digest you were shown (`check.digest`). It needs a recent sign-in with a passkey or a security key; otherwise the answer is 403 with `stepUp`. The realm signs a statement of the digest, of you and of the time. A later change of any row shows as unsigned.\n\nThe door of the portal's `POST /portal/agent-sponsorships/record`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"Signed.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, or the person is not the one the realm names, or the sign-in is too old or too weak, which `stepUp` says.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The record changed since you were shown it, or somebody is signing it.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The agents could not be read, or the record was not signed or stored.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-sponsorships/record",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`digest`:"not-the-digest-shown"}}}
    }
  })
op signAgentAccountabilityRecord(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"`check.digest`, as you were shown it.",`maxLength`:128})
    `digest`: string;
  },
  `responses/200/content/application~1json/schema`: AgentPortalAccountabilitySigned,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `stepUp`?: WithAcrValuesPromptMaxAge
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;

}
