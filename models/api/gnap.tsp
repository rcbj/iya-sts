// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/api/gnap.tsp
//
// TRANSACTION REPLAY PROTECTION FOR GNAP'S INTERACTION API (#2447).
//
// This document is generated and is not served. GET /gnap-api stays the
// hand-built index in gnap/gnap_interact.ts. These five operations are the
// doors; entering a user code and answering an approval are declared beside
// them because they redeem an identifier too (#2491). The interaction pages
// present no access token: the caller is the resource owner's sign-on
// session, read from the `sts_session` cookie after the CSRF binding.

import "../lib/api_lib.tsp";
import "./common.tsp";

using IyaSts.ApiLib;
using IyaSts.Api.Common;

@apiDocument(#{
  `openapi`:"3.1.0",
  `info`:#{
    `title`:"IYA STS GNAP interaction transactions",
    `version`:"0.0.0",
    `description`:"Transaction replay protection for GNAP's interaction API (#2447). The interaction index itself stays hand-built at GET /gnap-api. These five operations are the doors, and the two interaction acts that redeem an identifier are declared beside them (#2491). They are not served as this service's OpenAPI. A call is bound to the browser's session cookie by a CSRF token. The interaction pages do not present an access token."
  },
  `servers`:#[#{`url`:""}],
  `tags`:#[#{`name`:"GNAP"}],
  `x-iya-doc`:"gnap"
})
namespace IyaSts.Api.Gnap {

// The doors. The interaction pages present no access token; an identifier
// is bound to the browser's sign-on session, and is created and redeemed
// only after the CSRF binding (#2491). The operation ids are this
// document's own.

@endpoint("/gnap-api/transactions",
  "post",
  #{
    `operationId`:"postGnapTransactions",
    `tags`:#["GNAP"],
    `summary`:"Creates a transaction identifier",
    `description`:"Issues one identifier for a protected operation of this API. The identifier and the status handle are returned once. The identifier is bound to the browser's sign-on session, read from its `sts_session` cookie, and it can be redeemed only for the operation named here. Nothing here is redeemed.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The identifier, returned once.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The request did not validate.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"That operation cannot be started, or the browser is not bound to this session.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `429`:#{`description`:"Too many identifiers were created.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not store an identifier.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null}}}
  })
op `postGnapTransactions`(`parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The protected operation the identifier is for.",`minLength`:1,`maxLength`:256}) `operation`: string;
    @js(#{`description`:"The kind the operation declares."}) `type`: "api" | "navigation";
    @js(#{`description`:"Named only when that operation binds a resource.",`maxLength`:256}) `resource`?: string;
    @js(#{`description`:"How long the identifier stays usable, in seconds. A short ask is raised and a long ask is cut.",`minimum`:-9007199254740991,`maximum`:9007199254740991}) `ttlSeconds`?: integer
  },
  `responses/200/content/application~1json/schema`: {
    `ok`: boolean;
    `transactionId`: string;
    `statusHandle`: string;
    `type`: "api" | "navigation";
    `operation`: string;
    `expiresAt`: string
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/gnap-api/transactions/status",
  "post",
  #{
    `operationId`:"postGnapTransactionsStatus",
    `tags`:#["GNAP"],
    `summary`:"Reads a transaction by its status handle",
    `description`:"The handle is not a bearer and is not echoed. A handle this caller cannot see is the same answer as one that was never issued. The question does not redeem the identifier.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The state of the identifier.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The request did not validate.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The browser is not bound to this session.",`content`:#{`application/json`:#{`schema`:null}}},
      `404`:#{`description`:"No such transaction.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null}}}
  })
op `postGnapTransactionsStatus`(`parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The status handle returned when the identifier was created.",`maxLength`:256}) `statusHandle`: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`: boolean;
    `redemption`: string;
    `outcome`: string | null;
    `type`: string;
    `operation`: string;
    `expiresAt`: string;
    `redeemedAt`: string | null;
    `finishedAt`: string | null;
    `redemptionId`: string | null
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/gnap-api/transactions/revoke",
  "post",
  #{
    `operationId`:"postGnapTransactionsRevoke",
    `tags`:#["GNAP"],
    `summary`:"Revokes a transaction identifier before it is used",
    `description`:"Revokes one issued identifier of this caller, named by the status handle. An identifier that was already used stays used.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The identifier was revoked.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The identifier is expired or already revoked, or the request did not validate.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The browser is not bound to this session.",`content`:#{`application/json`:#{`schema`:null}}},
      `404`:#{`description`:"No such transaction.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null}}}
  })
op `postGnapTransactionsRevoke`(`parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The status handle returned when the identifier was created.",`maxLength`:256}) `statusHandle`: string
  },
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/gnap-api/transactions/probe",
  "post",
  #{
    `operationId`:"postGnapTransactionsProbe",
    `tags`:#["GNAP"],
    `summary`:"Redeems a transaction identifier",
    `description`:"A probe: it redeems an identifier and does nothing else, so a client can check how it handles one. The identifier is bound to the sign-on session that received it and to this one operation. It changes nothing else. Sending the same identifier again is refused. The interaction pages do not call it.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The identifier was redeemed.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The identifier is missing, malformed, expired or revoked.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The identifier is for a different operation or a different session, or the browser is not bound.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[]
  })
op `postGnapTransactionsProbe`(`parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "navigation",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/gnap-api/transactions/probe-navigation",
  "post",
  #{
    `operationId`:"postGnapTransactionsProbeNavigation",
    `tags`:#["GNAP"],
    `summary`:"Redeems a transaction identifier bound to the sign-on session",
    `description`:"A probe of the navigation kind. The identifier is bound to this sign-on session as well as to this caller and to this one operation. It changes nothing else. Sending the same identifier again is refused. The interaction pages do not call it.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The identifier was redeemed.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The identifier is missing, malformed, expired or revoked.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The identifier is for a different operation or a different session, or the browser is not bound.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[]
  })
op `postGnapTransactionsProbeNavigation`(`parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

// A MARKED INTERACTION ACT (#2491). Its route and its answers are the
// interaction API's own (`gnap/gnap_interact.ts`, GnapModel); this entry
// declares only that it redeems an identifier bound to the resource
// owner's sign-on session.
@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/gnap-api/code",
  "post",
  #{
    `operationId`:"enterUserCode",
    `tags`:#["GNAP"],
    `summary`:"Spends a user code",
    `description`:"RFC 9635 sections 4.1.2 and 4.1.3: the user code entered on the code page, which names the approval page it leads to.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie. Its identifier is bound to that session.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The act's answer: where the page goes next.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The body, or the identifier, was refused.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The identifier is for a different operation or a different session, or the browser is not bound.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[]
  })
op `enterUserCode`(`parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: { `ok`: boolean, ...Record<unknown> },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

// A MARKED INTERACTION ACT (#2491). Its route and its answers are the
// interaction API's own (`gnap/gnap_interact.ts`, GnapModel); this entry
// declares only that it redeems an identifier bound to the resource
// owner's sign-on session.
@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/gnap-api/approve/{id}",
  "post",
  #{
    `operationId`:"answerApproval",
    `tags`:#["GNAP"],
    `summary`:"The resource owner's answer",
    `description`:"The rights left ticked, the limits as lowered, and whether to say who they are.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie. Its identifier is bound to that session.",
    `parameters`:#[
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      },
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The grant the approval page asks about.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{`description`:"The act's answer: where the page goes next.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The body, or the identifier, was refused.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No caller the registry can bind.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The identifier is for a different operation or a different session, or the browser is not bound.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `415`:#{`description`:"Not a JSON body.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[]
  })
op `answerApproval`(`parameters/0/schema`: string,
  `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: { `ok`: boolean, ...Record<unknown> },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
}
