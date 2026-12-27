// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/api/agent_evidence.tsp
//
// The page an emailed workload-evidence link opens, on the account API
// (#3028, section 18). The person is the access token's subject, and the
// link's token says which request this is. main.tsp imports this file
// beside agent_portal.tsp.

import "../lib/api_lib.tsp";
import "./common.tsp";

using IyaSts.ApiLib;
using IyaSts.Api.Common;

namespace IyaSts.Api.Account {

@js(#{`description`:"A SPIFFE credential of the agent that is not revoked."})
model AgentEvidenceCredential {
  `id`: string;
  @js(#{`description`:"The SPIFFE ID."})
  `ref`: string;
}

@js(#{`description`:"The page: what the link asks for, that it is done, or why not."})
model AgentEvidenceView {
  `kind`: "evidence";
  @js(#{`description`:"The agent's id."})
  `agent`?: string;
  @js(#{`description`:"The agent's registered name, or empty."})
  `agentName`?: string;
  `credentials`?: AgentEvidenceCredential[];
  @js(#{`description`:"When the link stops working."})
  `expiresAt`?: string;
  @js(#{`description`:"The token the request presented, for the page's own form."})
  `token`?: string;
  @js(#{`description`:"Whether the evidence was recorded."})
  `submitted`?: boolean;
  @js(#{`description`:"Why the link was refused, in English."})
  `refused`?: string;
}

@js(#{`description`:"A refusal, and the page that says it."})
model AgentEvidenceRefused {
  `ok`?: boolean;
  `errors`?: string[];
  `messages`?: RefusalMessages;
  `error`?: string;
  `error_description`?: string;
  `view`?: AgentEvidenceView;
}

model AgentEvidenceSubmitted {
  `ok`: boolean;
  `message`: string;
  `view`: AgentEvidenceView;
}

@js(#{`minimum`:1,`maximum`:365})
@hoisted scalar AgentEvidenceDays extends integer;

@endpoint("/account-api/agent-evidence",
  "get",
  #{
    `operationId`:"getAgentEvidenceLink",
    `tags`:#["Workload evidence"],
    `summary`:"What a workload-evidence link asks for",
    `description`:"The agent a mailed link is about and its SPIFFE credentials, for the person the link was sent to. The link's token is in `X-Link-Token`. It signs nobody in. Nothing is spent. Without a token the answer says the page is opened from the link, and names no agent.\n\nThe door of the portal's `GET /portal/agent-evidence`.",
    `parameters`:#[
      #{
        `name`:"X-Link-Token",
        `in`:"header",
        `required`:false,
        `schema`:null,
        `description`:"The single-use secret the link carried in its fragment."
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"What the link asks for.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`, with the `view` the page is drawn from.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, the access policy refused the person, the link was sent to somebody else, or the person is no longer the agent's owner, an operator or an administrator.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The link could not be confirmed unused, or the register could not be read.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/agent-evidence"
  })
op getAgentEvidenceLink(
  `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AgentEvidenceView,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: AgentEvidenceRefused,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: AgentEvidenceRefused,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: AgentEvidenceRefused,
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
@endpoint("/account-api/agent-evidence",
  "post",
  #{
    `operationId`:"submitOwnAgentEvidence",
    `tags`:#["Workload evidence"],
    `summary`:"Record your workload evidence",
    `description`:"Records the SHA-256 digest of `text` on the agent, as an administrator's `attestWorkload` does, and spends the link. The text is not kept. The link works once. It is not spent when the evidence itself is refused.\n\nThe door of the portal's `POST /portal/agent-evidence`.",
    `parameters`:#[],
    `responses`:#{
      `200`:#{
        `description`:"Recorded.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`, with the `view` the page is drawn from.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token does not carry `account:manage`, the access policy refused the person, the link was sent to somebody else, or the person is no longer the agent's owner, an operator or an administrator.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The link could not be confirmed unused, or the register could not be read.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/agent-evidence",
    `requestBody`:#{
      `required`:true,
      `content`:#{`application/json`:#{`schema`:null,`example`:#{`token`:"no-such-link",`credential`:"no-such-credential",`text`:"The billing worker, from our own build",`expiresInDays`:30}}}
    }
  })
op submitOwnAgentEvidence(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The token from the mailed link.",`minLength`:1,`maxLength`:512})
    `token`: string;
    @js(#{`description`:"Which of the agent's SPIFFE credentials the evidence is about, by its id.",`minLength`:1,`maxLength`:128})
    `credential`: string;
    @js(#{`description`:"What you know of the workload. Only its digest is kept.",`minLength`:1,`maxLength`:4096})
    `text`: string;
    @js(#{`description`:"How many days the evidence counts."})
    `expiresInDays`: AgentEvidenceDays;
  },
  `responses/200/content/application~1json/schema`: AgentEvidenceSubmitted,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: AgentEvidenceRefused,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: AgentEvidenceRefused,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: AgentEvidenceRefused,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4
): void;
}
