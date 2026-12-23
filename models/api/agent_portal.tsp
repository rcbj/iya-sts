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

@js(#{`description`:"One approval task or notification."})
model AgentPortalTaskRow {
  `id`?: string;
  `summary`?: string;
  `at`?: string;
}

@js(#{`description`:"One transaction an agent asks this person to approve."})
model AgentPortalApprovalRow {
  `id`?: string;
  @js(#{`description`:"`approved` is an approval the agent has not used yet, which can be withdrawn."})
  `state`?: "pending" | "approved";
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
  `paymentId`?: string;
  `payee`?: string;
  @js(#{`description`:"A decimal number as text, exactly as it is approved."})
  `amount`?: string;
  `currency`?: string;
  `scopes`?: string[];
  `audiences`?: string[];
  `risk`?: string;
  `answeredBy`?: string;
  `at`?: string;
  `expiresAt`?: string;
}

@js(#{`description`:"One agent host as the portal draws it."})
model AgentPortalHost {
  `id`?: string;
  `displayName`?: string;
  `owners`?: string[];
  `operators`?: string[];
  `roles`?: string[];
  `live`?: integer;
  `unique`?: integer;
  `role`?: "" | "owner" | "operator" | "both";
}

model AgentPortalTaskList {
  `kind`?: "tasks";
  `rows`?: AgentPortalApprovalRow[];
  `paging`?: AgentPortalPaging;
}

model AgentPortalNoticeList {
  `kind`?: "notices";
  `rows`?: AgentPortalTaskRow[];
  `paging`?: AgentPortalPaging;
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
  `ok`: boolean;
  `message`?: string;
  `view`?: AgentPortalHostPage;
}

@endpoint("/account-api/agent-approvals",
  "get",
  #{
    `operationId`:"getAgentApprovalTasks",
    `tags`:#["Approval tasks"],
    `summary`:"Approval tasks waiting for you",
    `description`:"One page (`paging`, moved by `page`) of the transactions agents have asked the access token's subject to approve: the agent, the delegation, the session, the payment, the payee, the amount and what the token would allow. Twenty rows. The query does not name a person.\n\nThe door of the portal's `GET /portal/agent-approvals`.",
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
    `x-mirrors`:"GET /portal/agent-approvals"
  })
op getAgentApprovalTasks(
  @js(#{`maxLength`:32}) `parameters/0/schema`: string,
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
    `summary`:"Approves or denies one agent transaction",
    `description`:"`id` is a request from the list. `approve` needs a recent sign-in, and one with a passkey or a security key where the delegation asks for it; otherwise the answer is 403 with `stepUp`. `deny` needs neither, and on a request that was approved and not used it withdraws the approval. The first answer counts, and an agent's own token is refused.\n\nThe door of the portal's `POST /portal/agent-approvals`.",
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
        `description`:"Whether the request had already been answered could not be asked, so nothing was recorded. Try again after `Retry-After`.",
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
    `action`: "approve" | "deny";
    @js(#{`description`:"The request's id.",`maxLength`:64})
    `id`: string;
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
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
    `description`:"One page (`paging`, moved by `page`) of the notifications for the access token's subject. Twenty rows, the same size as Resources I own. The query does not name a person.\n\nThe door of the portal's `GET /portal/agent-notifications`.",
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

}
