// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/api/authn.tsp
//
// Written by hand (#1390). THE AUTHENTICATION API OPENAPI DOCUMENT'S SOURCE:
// `models/tools/generate.mjs` compiles it during the image build, the service
// serves the result and holds every answer to it.
//
// The reasoning below sat beside the code this replaced.
//
//
//
// ---------------------------------------------------------------------------
// WHAT `/authn-api` ANSWERS, PER OPERATION AND STATUS (#1353), keyed by
// operationId. `common/response_model_kit.ts` says how a model is written;
// `tests/openapi_response_models.js` fails on an operation with none.
//
// **AN ANSWER THAT DOES NOT FIT IS NOT SENT, AND HERE THAT MEANS SOMEBODY
// CANNOT SIGN IN.** So each model is the UNION of what every branch can send,
// read from the code that builds it, and hardly anything is `required`:
//
//   * a view is `authn/authn.ts`'s (`screenView()`, `selectIdpView()`,
//     `accountsView()`, `passwordChangeView()`, `mfaView()` and what it calls),
//     `authn/email_factor.ts`'s, `oauth-oidc/consent_screen.ts`'s,
//     `logout/logout.ts`'s or `oid4vc/vc_signin.ts`'s;
//   * an act's answer is one of the shapes `authn.ts` lists under *What the
//     sign-in screen's acts answer*, and a refusal of one carries the same
//     members at whichever status it was refused with, so `Models.act()` names
//     one model for every status an act can refuse at. `refuse()` in
//     `authn_api.ts` adds `error` and `error_description` to `ok` and `errors`,
//     and a refusal may come from there as well as from the module that owns
//     the act.
//
// **`Kit.applyModels()` GIVES A STATUS WITH NO MODEL OF ITS OWN THE 200's WHEN
// IT IS 400**, so every operation here names its 400: a view's would otherwise
// be a refusal held to the view's members.
//
// **A GEOFENCE REFUSES IN PLAIN TEXT** (`CellPlacement.servePermitted()`): a
// person homed in another cell who may not be served from here gets a 403 as
// `text/plain` from the first-factor acts, so those declare both media types
// (`Models.withGeofence()`). The validator refuses a media type a status does
// not declare, and this is the one non-JSON answer this API has.
//
// **WHAT IS NOT MODELLED AS A CLOSED OBJECT, AND WHY** — two places, each with
// its reason in `x-free-form`: the inner paths of this API's own OpenAPI
// document, and the `limits` member of an RFC 9396 authorization detail, whose
// members beyond the six `common/access_limits.ts` names are the API's own
// under a schema an operator declared.
//
// No function here is entered and left out loud: each runs only while this
// table is built, once per load, as `common/response_model_kit.ts`'s helpers
// do, and this module has no logger of its own for the same reason.
// ---------------------------------------------------------------------------
// How a model is listed: helpers, on the code style's rule, each run only while
// this table is built (see the header for why none logs).
// SEVERAL DOCUMENTS IN ONE PLACE (a step's page is `mfaView()`'s or the
// emailed factor's, a sign-out's view an inventory, a result or a refusal)
// ARE ONE CLOSED OBJECT HOLDING EVERY ONE'S MEMBERS, not an `anyOf`: what is
// being
// guarded is a member nobody declared, and an `anyOf`'s failure names every
// arm's complaint about every member, where this names the member. An
// enumerated member takes each document's values.
// A view: its answer, and a refusal of the request. `extra` for a view that
// has refusals of its own.
// An act: every status it can refuse at carries the same members as its
// success, because the same functions answer them. 415 and the other binding
// refusals are `refuse()`'s, which that model holds too.
// The acts through `screenAct()` and `certificateSignIn()`, which may meet
// `servePermitted()`: see the header.
// ---------------------------------------------------------------------------
// THE REFUSALS.
// ---------------------------------------------------------------------------
// A refusal, from the gate or from a handler. `next` because several handlers
// answer `{ ok: false, next: 'refused', errors }` at a status no operation
// lists (a 500 from the wallet's door, a 429 at a passkey's options); the two
// `error` members because `oauthError()` and `refuse()` carry them, and the
// session store's 503 (`refuseUnread()`) carries only them.
// `refuse()`'s members and the rest of a plain refusal, for spreading into an
// answer that may also be one.
// ---------------------------------------------------------------------------
// WHAT SEVERAL VIEWS SHARE.
// ---------------------------------------------------------------------------
// `preferredLanguageOf()`: a person's own language, for the browser's chooser.
// `common/applications.js`, `clientDisplayOf()` (#1300): null where the client
// registered no logo, policy or terms.
// The calling protocol's own rows, drawn as they are.
// `partnerLinks()`: one federation partner as a link.
// `accountRows()`: a signed-in account has `signedInAt` and `authTime`, a
// remembered one `signedOutAt`.
// ---------------------------------------------------------------------------
// WEBAUTHN'S OPTIONS (WebAuthn Level 3), as this service's own vocabulary
// carries them: `authn/webauthn_policy.ts` hands the browser's script these
// and the script builds the dictionaries from them, so `algorithms` here is
// `pubKeyCredParams`'s COSE identifiers and `credProps` and `minPinLength` are
// the extensions asked for.
// ---------------------------------------------------------------------------
// `creationOptions()`, and `upgradeCreationOptions()` over it. An algorithm
// name with no COSE identifier would be `undefined` in the list, which JSON
// writes as null, so an item may be null: the page's complaint about that is
// more use to a person than a 500 here.
// `requestOptions()` and `discoverableRequestOptions()`.
// `webauthnFacts()` and `upgradeStepFacts()`: the retry's facts; `upgrade` is
// the second's.
// `facts.ceremony`, the members both a ceremony's own answer and the view it
// was deleted from speak of.
// A reason this step's ceremony cannot run, told before it does.
// `webauthnFacts()` less `ceremony`, which `mfaView()` deletes;
// `upgradeStepFacts()` answers the same members with `postLogin.upgrade` set.
// ---------------------------------------------------------------------------
// THE SIGN-IN SCREEN.
// ---------------------------------------------------------------------------
// `screenView()`.
// `partnersOf()`.
// `kerberosOption()`.
// `walletOption()`.
// ---------------------------------------------------------------------------
// A STEP'S PAGE: `mfaView()`, with the member its page adds, or the emailed
// factor's `view()`, which is a different document in the same place.
// ---------------------------------------------------------------------------
// `stepLinks()`.
// `mfaSetupFacts()`.
// `EmailFactor.view()`: `stepFacts()` where the step is live; `elsewhere`,
// `open` and `end` (its `endView()`) otherwise.
// ---------------------------------------------------------------------------
// THE WALLET'S VIEWS (#574), `oid4vc/vc_signin.ts`: a start, a wait, or a
// refusal of kind `refused` (`refusedView()`).
// ---------------------------------------------------------------------------
// `VcVerifier.dcApiRequestFor()`.
// ---------------------------------------------------------------------------
// THE ANSWERS TO AN ACT.
// ---------------------------------------------------------------------------
// The next step, or its refusal: `authn.ts`'s `screenRefused()` (`location`
// where a step's end refused the session, `passkey` after a refused passkey),
// `stepAnswer()`, `leave()`, `restartFrom()`, `sendHome()` (`home-cell`, whose
// `fields` are a request's own parameters), `stepRefused()`,
// `passwordChangeRefused()`, the emailed factor's `endAnswer()` (`end`) and
// `sendAct()` (`stay`), the account picker's and the consent screen's answers
// are all this.
// `POST /wallet`, the poll and the Digital Credentials API's answer: a wait, a
// refusal with its view (`VcSignin.refuse()`), or what `finish()` ends in,
// which is whatever a sign-in's end is, a next step included.
// A row of a sign-out's result.
// `accountStep()`.
// `subjectRefusal()`: a name that may not be used, and nobody to act on.
// `resultView()`.
// `POST /logout` and `/logout/accounts` (`signOutAct()`,
// `signOutAccountsAct()`): the result, the signed-out document's form, the next
// page, or a refusal.
// ---------------------------------------------------------------------------
// THE SIGN-OUT'S INVENTORY: `Logout.row()`'s members, whichever family's
// `collect()` made it (each passes only those; `secret` is deleted on the way
// out). A LDAP connection's id is a socket's number or its address, and a row
// can come from a store that recorded nothing, hence the handle's two types and
// the times' null: a sign-out page refused over a missing timestamp would be
// the worst page to lose.
// ---------------------------------------------------------------------------
// `inventoryFor()`.
// ---------------------------------------------------------------------------
// THE CONSENT SCREEN: `consentView()`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE ACTS, BY WHAT THEY ANSWER.
// ---------------------------------------------------------------------------
// `accountsRefused()`, and the 503 of a set that could not be read.
// `refuse()` at the wallet's door, with `answerDcApi()`'s statuses (400 and
// 403) and a claim store's 503 among them.
// The members every view's envelope has beside the view.
// A step's page: `mfaStep()`. A refused emailed-factor page is a whole answer
// with its `end` view and `errors`, and a refused second-factor page
// `refuse()`'s, both at 400.
// `startView()`, `waitView()` and what `admitted()`, `startable()`, `closed()`
// refuse them with.
// `signOutView()`: the inventory, the account step where the browser holds
// several, or `subjectRefusal()`.
// `signOutAccountsView()`, or `accountsOff()`.
// --- the screen -----------------------------------------------------------
// `go` where fewer than two partners are left: the screen, instead.
// `AuthnApi.passkeyOptions()`, and `refuse()` before it.
// --- the forced password change -------------------------------------------
// --- the steps after the screen -------------------------------------------
// `mfaWebauthnOptions()`: `facts.ceremony`, or `stepRefused()`.
// --- the wallet -----------------------------------------------------------
// --- the sign-out ---------------------------------------------------------
// --- several accounts in one browser --------------------------------------
// `browserAccounts()`, with `anotherAccount` where the setting is on.
// --- the consent screen ---------------------------------------------------

import "../lib/api_lib.tsp";
import "./common.tsp";

using IyaSts.ApiLib;
using IyaSts.Api.Common;

@apiDocument(#{
  `x-iya-every-operation`:#[#{`name`:"X-Requested-With",`in`:"header",`required`:false,`description`:"Added by an Android WebView, naming the application that hosts the page. This API reads nothing in it.",`schema`:#{`type`:"string"}},#{`name`:"X-Step-Id",`in`:"header",`required`:false,`description`:"A sign-in step's id (#1454), kept out of every address: a page sends `-` in place of the id in a `/mfa/`, `/pending/`, `/password-change/` or `/consent/` path and the id here. Read only on those paths.",`schema`:#{`type`:"string"}},#{`name`:"X-Step-Query",`in`:"header",`required`:false,`description`:"The `authn`, `mfa` and `enrol` query values a page took off the address (#1454), as a query string. Read as if they were in the query.",`schema`:#{`type`:"string"}}],
  `openapi`:"3.1.0",
  `info`:#{
    `title`:"Iya-STS Sign-in API",
    `version`:"0.0.0",
    `description`:"The sign-in screen's API: what the screen offers for a pending sign-in, and the acts it sends. Unauthenticated and keyed by the pending sign-in's id; every act is bound to the browser's session cookie by a CSRF token. Answers name the next step; refusals are English and carry no error code. And the sign-out page's (#577): what a sign-out would end for the person the session names, and the act that ends it."
  },
  `servers`:#[#{`url`:""}],
  `tags`:#[#{`name`:"Sign-in"}],
  `x-iya-doc`:"authn"
})
namespace IyaSts.Api.Authn {
  

// THE ID A SIGN-IN, A PASSWORD CHANGE, A STEP AND A CONSENT ARE NAMED BY IN A
// PATH (#1579): what `authn/authn_api.ts` held each `{id}` to by hand.
@js(#{
    `minLength`:1,
    `maxLength`:4096,
    `pattern`:"^[A-Za-z0-9_-]+$",
    `description`:"The sign-in's, the step's or the consent's id: base64url with no padding."
  }) @component scalar SignInId extends string;

@endpoint("/authn-api",
  "get",
  #{
    `operationId`:"getIndex",
    `tags`:#["Sign-in"],
    `summary`:"Lists every operation of this API",
    `description`:"Each operation, its method and path, and the sign-in page or control it is the door of.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[]
  })
op `getIndex`(`responses/200/content/application~1json/schema`: {
    `api`?: string;
    `openapi`?: string;
    `operations`?: ({
      `method`?: "GET" | "POST";
      `path`?: string;
      `operationId`?: string;
      `access`?: string;
      `mirrors`?: NullableString;
      `action`?: NullableString;
      `summary`?: string;
      @js(#{`description`:"The transaction this operation redeems, or null when it redeems none."}) `transaction`?: TransactionIndexMark | null
    })[]
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/openapi.json",
  "get",
  #{
    `operationId`:"getOpenApi",
    `tags`:#["Sign-in"],
    `summary`:"This API's OpenAPI document",
    `description`:"Generated from the operation table and its body schemas.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[]
  })
op `getOpenApi`(`responses/200/content/application~1json/schema`: {
    `openapi`?: string;
    `info`?: WithTitleVersionDescription;
    `servers`?: ({`url`?: string})[];
    `tags`?: ({`name`?: string})[];
    @js(#{
      `x-free-form`:"The operations and components of an OpenAPI document are that specification's vocabulary, not this API's, and this document describes itself with them.",
      `x-free-form-kind`:"openapi",
      `description`:"The operations and components of an OpenAPI document are that specification's vocabulary, not this API's, and this document describes itself with them."
    }) `paths`?: unknown;
    @js(#{
      `x-free-form`:"The operations and components of an OpenAPI document are that specification's vocabulary, not this API's, and this document describes itself with them.",
      `x-free-form-kind`:"openapi",
      `description`:"The operations and components of an OpenAPI document are that specification's vocabulary, not this API's, and this document describes itself with them."
    }) `components`?: unknown
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@js(#{
    `additionalProperties`:false,
    `properties`:#{`name`:#{`type`:"string"},`mfaNote`:#{`type`:"boolean"},`handoff`:#{`type`:"string",`description`:"Where `certSignIn.handoff` is on and no certificate has arrived yet (#2012): the link to the listener that asks for a smart card or certificate, `/authn/certificate/continue?h=…`, with `name` empty."},`handoffAction`:#{`type`:"string",`description`:"Where the certificate listener is another host (#1342): the POST action on that host. The proof is the body, not the URL."},`proof`:#{`type`:"string",`description`:"The cross-host handoff proof, posted to `handoffAction` (#1342). Absent on the same-host link."},`signInAction`:#{`type`:"string",`description`:"Where the sign-in shell has no pending id and `certSignIn.handoff` is on (#1342): the direct name's `POST /tls/sign-in`. The navigation token is not a member of this object."},`refused`:#{`type`:"string",`description`:"What that listener refused last, in English, or empty (#2012)."}},
    `$types`:#["object","null"]
  }) @hoisted model get_authn_api_pending__id__r200_application_json_view_certificate_h4 {}

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `kind`:#{`type`:"string",`enum`:#["own-one","own-many","any"]},
      `options`:#{
        `type`:"array",
        `items`:#{
          `type`:"object",
          `additionalProperties`:false,
          `properties`:#{
            `id`:#{`type`:"string"},
            `label`:#{`type`:"string"},
            `protocolLabel`:#{`type`:"string"},
            `peer`:#{`type`:"string"},
            `category`:#{`type`:"string"},
            `provider`:#{`type`:"string"},
            `href`:#{`type`:"string"}
          }
        }
      }
    },
    `$types`:#["object","null"]
  }) @hoisted model get_authn_api_pending__id__r200_application_json_view_partners_h6 {}

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `state`:#{`type`:"string",`enum`:#["offered","withheld-key","withheld-mfa"]},
      `href`:#{`type`:"string"}
    },
    `$types`:#["object","null"]
  }) @hoisted model get_authn_api_pending__id__r200_application_json_view_kerberos_h7 {}

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `state`:#{`type`:"string",`enum`:#["offered","withheld"]},
      `mfaNote`:#{`type`:"boolean"},
      `href`:#{`type`:"string"},
      `siop`:#{`type`:"string"}
    },
    `$types`:#["object","null"]
  }) @hoisted model get_authn_api_pending__id__r200_application_json_view_wallet_h8 {}

@endpoint("/authn-api/pending",
  "get",
  #{
    `operationId`:"getNoStep",
    `tags`:#["Sign-in"],
    `summary`:"The sign-in shell when no pending sign-in is named",
    `description`:"Answered only when `global.mtlsBaseUrl` is set (#1342). The arrival session is required. `navigationToken` and `signInAction` are present only when that base is set and `certSignIn.handoff` is on; otherwise the answer is `ok`, `csrf` and `view`, and neither field. `navigationToken` is not a member of `view`.\n\nThe door of `GET /authn/login` with no `authn` query.",
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: the mutual-TLS base is empty, so a missing id is still a missing id.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"Refused: no arrival session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[]
  })
op `getNoStep`(
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `csrf`?: string;
    `navigationToken`?: string;
    `signInAction`?: string;
    `view`?: {
      `screen`?: boolean;
      `certificate`?: get_authn_api_pending__id__r200_application_json_view_certificate_h4;
    }
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;


@endpoint("/authn-api/pending/{id}",
  "get",
  #{
    `operationId`:"getScreen",
    `tags`:#["Sign-in"],
    `summary`:"What the sign-in screen offers for a pending sign-in",
    `description`:"The screen's view, as facts and no words: the authentication policy's mechanisms, the passkey policy's boxes, the demands the calling protocol made, the partners, the Kerberos and wallet doors, what this mode checks, and the protocol's own rows — and `csrf`, the token every act on this sign-in carries.\n\nThe door of the sign-in surface's `GET /authn/login`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/login"
  })
op `getScreen`(`parameters/0/schema`: SignInId,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `csrf`?: string;
    `uiLocales`?: string;
    `preferredLanguage`?: WithValuePopulated;
    `view`?: {
      `id`?: string;
      `base`?: string;
      `protocol`?: string;
      `application`?: string;
      `error`?: string;
      `refusal`?: NullableRefusal;
      `locked`?: string;
      `hint`?: string;
      `screen`?: boolean;
      `password`?: boolean;
      `keys`?: {
        `enabled`?: boolean;
        `mfaAllowed`?: boolean;
        `primaryAllowed`?: boolean
      };
      `demands`?: {
        `mfa`?: boolean;
        `key`?: boolean;
        `passwordless`?: boolean;
        `via`?: string
      };
      `remember`?: boolean;
      `rememberChosen`?: boolean;
      `chooseRoles`?: boolean;
      `anonymous`?: boolean;
      `passkey`?: boolean;
      `usernameless`?: boolean;
      `email`?: WithCodeLink;
      `clientDisplay`?: NullableObject30;
      `reauthentication`?: string;
      `certificate`?: get_authn_api_pending__id__r200_application_json_view_certificate_h4;
      `postQuantumRequired`?: NullableObject31;
      `forgot`?: string;
      `partners`?: get_authn_api_pending__id__r200_application_json_view_partners_h6;
      `kerberos`?: get_authn_api_pending__id__r200_application_json_view_kerberos_h7;
      `wallet`?: get_authn_api_pending__id__r200_application_json_view_wallet_h8;
      `verifiesCredentials`?: boolean;
      `fingerprint`?: boolean;
      `details`?: (WithLabelValueNote)[]
    }
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/partners",
  "get",
  #{
    `operationId`:"getPartners",
    `tags`:#["Sign-in"],
    `summary`:"The federation partners a sign-in may choose between",
    `description`:"Resolved again from the application's entry; with fewer than two left, `go` names the sign-in screen instead.\n\nThe door of the sign-in surface's `GET /authn/select-idp`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/select-idp"
  })
op `getPartners`(`parameters/0/schema`: SignInId,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `csrf`?: string;
    `uiLocales`?: string;
    `preferredLanguage`?: WithValuePopulated;
    `view`?: {
      `id`?: string;
      `base`?: string;
      `protocol`?: string;
      `application`?: string;
      `problems`?: (string)[];
      `partners`?: ({
        `id`?: string;
        `label`?: string;
        `protocolLabel`?: string;
        `peer`?: string;
        `category`?: string;
        `provider`?: string;
        `href`?: string
      })[];
      `details`?: (WithLabelValueNote)[]
    };
    `go`?: string
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/pending/{id}/password",
  "post",
  #{
    `operationId`:"signInWithPassword",
    `tags`:#["Sign-in"],
    `summary`:"Signs in with a username and password, or a passkey for the named account",
    `description`:"The Sign In button: the password checked (in product mode), rate limited by identity and address, the risk assessed, the issuance policy asked, and the second factor, the set-up step or the forced password change answered as the next step. `webauthn_only` asks for a passkey instead of the password.\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`text/plain`:#{`schema`:null},`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`username`:"nobody-example",`password`:"not-the-password"}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `signInWithPassword`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `username`?: EmptyTextOrStringMin1Max256;
    @js(#{`maxLength`:1024}) `password`?: string;
    `use_webauthn`?: EmptyTextOr01TrueFalseOnOffYesNo;
    `webauthn_only`?: EmptyTextOr01TrueFalseOnOffYesNo;
    `remember_browser`?: EmptyTextOr01TrueFalseOnOffYesNo;
    `choose_roles`?: EmptyTextOr01TrueFalseOnOffYesNo;
    @js(#{`maxLength`:64,`pattern`:"^[A-Za-z0-9]*$"}) `device_fp`?: string
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  `responses/403/content/text~1plain/schema`: string,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/cancel",
  "post",
  #{
    `operationId`:"cancelSignIn",
    `tags`:#["Sign-in"],
    `summary`:"Declines the sign-in",
    `description`:"Cancel: the calling protocol is told the person declined (`authn_error=access_denied`) at `location`.\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`text/plain`:#{`schema`:null},`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `cancelSignIn`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  `responses/403/content/text~1plain/schema`: string,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

@endpoint("/authn-api/pending/{id}/anonymous",
  "post",
  #{
    `operationId`:"continueAnonymously",
    `tags`:#["Sign-in"],
    `summary`:"Continues without signing in",
    `description`:"Where `authn.unauthenticatedSessions` is on: a session that records that nobody authenticated.\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`text/plain`:#{`schema`:null},`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`remember_browser`:"0"}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `continueAnonymously`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithRememberBrowserMaxLengthPatternEtc4,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  `responses/403/content/text~1plain/schema`: string,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

@endpoint("/authn-api/pending/{id}/certificate",
  "post",
  #{
    `operationId`:"continueWithCertificate",
    `tags`:#["Sign-in"],
    `summary`:"Continues as the holder of the connection's TLS client certificate",
    `description`:"Where the view offers `certificate` (#1051): the TLS client certificate this connection presented, its revocation consulted, the identity gate asked for this sign-in's realm, and an application's certificate refused — the checks `GET /tls/sign-in` makes — as a first factor, `amr [\"swk\"]`. The authentication policy, the risk and the issuance policy decide as for any first factor, and a second factor is the next step where one is needed.\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`text/plain`:#{`schema`:null},`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`remember_browser`:"0"}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `continueWithCertificate`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithRememberBrowserMaxLengthPatternEtc4,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  `responses/403/content/text~1plain/schema`: string,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

  

@endpoint("/authn-api/pending/{id}/email",
  "post",
  #{
    `operationId`:"signInByEmail",
    `tags`:#["Sign-in"],
    `summary`:"Mails a sign-in code or link as a first factor",
    `description`:"Where the authentication policy accepts one (#64): the next step is the page that waits for it, the same whether or not the account exists.\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`text/plain`:#{`schema`:null},`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`username`:"nobody-example",`kind`:"code"}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `signInByEmail`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `username`?: EmptyTextOrStringMin1Max256;
    `kind`: "code" | "link";
    `remember_browser`?: EmptyTextOr01TrueFalseOnOffYesNo;
    `choose_roles`?: EmptyTextOr01TrueFalseOnOffYesNo;
    @js(#{`maxLength`:64,`pattern`:"^[A-Za-z0-9]*$"}) `device_fp`?: string
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  `responses/403/content/text~1plain/schema`: string,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/passkey/options",
  "post",
  #{
    `operationId`:"passkeyOptions",
    `tags`:#["Sign-in"],
    `summary`:"Arms a passkey ceremony with no username",
    `description`:"A single-use challenge on the pending sign-in, the RP ID and the request options, for the button and the username field's autofill (conditional mediation).\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `passkeyOptions`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc8,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc8,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc8,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc8,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc8,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/pending/{id}/passkey",
  "post",
  #{
    `operationId`:"signInWithPasskey",
    `tags`:#["Sign-in"],
    `summary`:"Signs in with a passkey and no username",
    `description`:"The ceremony's result, verified with user verification required against the challenge `passkey/options` armed.\n\nThe door of the sign-in surface's `POST /authn/login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`text/plain`:#{`schema`:null},`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`credential`:"{}"}}}},
    `x-mirrors`:"POST /authn/login"
  })
op `signInWithPasskey`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`maxLength`:65536}) `credential`?: string;
    `remember_browser`?: EmptyTextOr01TrueFalseOnOffYesNo;
    `choose_roles`?: EmptyTextOr01TrueFalseOnOffYesNo;
    @js(#{`maxLength`:64,`pattern`:"^[A-Za-z0-9]*$"}) `device_fp`?: string
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  `responses/403/content/text~1plain/schema`: string,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/password-change/{id}",
  "get",
  #{
    `operationId`:"getPasswordChange",
    `tags`:#["Sign-in"],
    `summary`:"The forced password change a sign-in is waiting on",
    `description`:"Whose password, and why it must be changed now where there is a reason to give; `csrf` as for the screen.\n\nThe door of the sign-in surface's `GET /authn/password-change`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The password change step's id.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/password-change"
  })
op `getPasswordChange`(`parameters/0/schema`: SignInId,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `csrf`?: string;
    `uiLocales`?: string;
    `preferredLanguage`?: WithValuePopulated;
    `view`?: {`id`?: string; `username`?: string; `notice`?: string;
              `noticeRefusal`?: NullableRefusal}
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/password-change/{id}",
  "post",
  #{
    `operationId`:"changePassword",
    `tags`:#["Sign-in"],
    `summary`:"Stores the new password and continues the sign-in",
    `description`:"Held to the password policy; the sign-in then continues exactly as after the password step — second factor included.\n\nThe door of the sign-in surface's `POST /authn/password-change`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The password change step's id.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`new_password`:"not",`confirm_password`:"equal"}}}},
    `x-mirrors`:"POST /authn/password-change"
  })
op `changePassword`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`maxLength`:1024}) `new_password`?: string;
    @js(#{`maxLength`:1024}) `confirm_password`?: string
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/password-change/{id}/start-over",
  "post",
  #{
    `operationId`:"startOverFromPasswordChange",
    `tags`:#["Sign-in"],
    `summary`:"Leaves the forced password change and starts the sign-in over",
    `description`:"Changes nothing: the step is ended and the pending sign-in it was minted from is put back under its id, so the request it carries completes after the person signs in again. `next: redirect` to the sign-in screen.\n\nThe door of the sign-in surface's `POST /authn/password-change`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The password change step's id.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/password-change"
  })
op `startOverFromPasswordChange`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}",
  "get",
  #{
    `operationId`:"getStep",
    `tags`:#["Sign-in"],
    `summary`:"What a second-factor or emailed-factor step's page shows",
    `description`:"The step's view for the page `page` names (`totp`, `webauthn`, `backup-code`, `password`, `setup`, `email-code`, `email-link`, `email-link-open`, `post-login`; the step's own where left out), as facts and no words: the person, the ways round the factor asked for, the set-up step's choice and its authenticator app's `otpauth:` URI, the passkey ceremony's description, an emailed factor's state — and `csrf`. Refused (400) where the page could never be drawn for the step: an expired step, a code page for somebody with no authenticator app, a passkey page for somebody holding no passkey (any key may answer the step since #1135; the authentication policy decides whether this use is open). `key` names the passkey a person chose where the passkey policy offers them one by one.\n\nThe door of the sign-in surface's `GET /authn/totp, /authn/webauthn, /authn/backup-code, /authn/password-factor, /authn/mfa-setup, /authn/email-code, /authn/email-link, /authn/email-link/open, /authn/post-login`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which of the step's pages; the step's own where left out.",
        `example`:"totp"
      },
      #{
        `name`:"key",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The passkey a person chose, where the passkey policy offers them one by one (#534)."
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/totp, /authn/webauthn, /authn/backup-code, /authn/password-factor, /authn/mfa-setup, /authn/email-code, /authn/email-link, /authn/email-link/open, /authn/post-login, /authn/roles, /authn/terms"
  })
op `getStep`(`parameters/0/schema`: SignInId,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`enum`:#["totp","webauthn","backup-code","password","setup","email-code","email-link","email-link-open","post-login","roles","terms"]}]}}) `parameters/1/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:4096,`pattern`:"^[A-Za-z0-9_-]+$"}]}}) `parameters/2/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithOkCsrfUiLocalesEtc82,
  `responses/400/content/application~1json/schema`: WithOkCsrfUiLocalesEtc82,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/totp",
  "post",
  #{
    `operationId`:"checkCode",
    `tags`:#["Sign-in"],
    `summary`:"Checks a one-time code from an authenticator app",
    `description`:"RFC 6238, checked in every mode and rate limited by identity and address; a refused code keeps the step. With `code2` as well, the two are consecutive codes of the person's HOTP token, which resynchronise it (RFC 4226 section 7.4) and finish the step, behind the same budget.\n\nThe door of the sign-in surface's `POST /authn/totp`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`code`:"000000"}}}},
    `x-mirrors`:"POST /authn/totp"
  })
op `checkCode`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithMaxLengthCodeCode2,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/backup-code",
  "post",
  #{
    `operationId`:"spendRecoveryCode",
    `tags`:#["Sign-in"],
    `summary`:"Checks and spends a recovery code",
    `description`:"In place of the second factor; a code that cannot be marked spent is refused.\n\nThe door of the sign-in surface's `POST /authn/backup-code`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`code`:"no-such-code"}}}},
    `x-mirrors`:"POST /authn/backup-code"
  })
op `spendRecoveryCode`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {@js(#{`maxLength`:64}) `code`?: string},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/password",
  "post",
  #{
    `operationId`:"checkFactorPassword",
    `tags`:#["Sign-in"],
    `summary`:"Checks a password as the second factor after a wallet",
    `description`:"Rate limited on the sign-in bucket.\n\nThe door of the sign-in surface's `POST /authn/password-factor`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`password`:"not-the-password"}}}},
    `x-mirrors`:"POST /authn/password-factor"
  })
op `checkFactorPassword`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {@js(#{`maxLength`:1024}) `password`?: string},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

  

@js(#{
    `description`:"The lane (#643): `primary` (the person's own user handle) or `pqc` (the second handle). `classical` is the deprecated name of `primary` (#2444): still accepted, read as `primary`, and never answered."
  }) @hoisted union post_authn_api_mfa__id__webauthn_options_b_application_json_lane_h49 {
    EmptyText,
    "primary" | "pqc" | "classical"
  }

  

@hoisted union post_authn_api_mfa__id__webauthn_options_b_application_json_algorithms_h51 {
    EmptyText,
    "classical"
  }

@endpoint("/authn-api/mfa/{id}/webauthn/options",
  "post",
  #{
    `operationId`:"passkeyStepOptions",
    `tags`:#["Sign-in"],
    `summary`:"Arms the passkey step's ceremony",
    `description`:"The step's challenge, the RP ID, the user (its handle and display name), the keys allowed and excluded and the passkey policy's options, for `navigator.credentials.create()` or `.get()` as `mode` says. `lane` (`primary` or `pqc`; `classical`, `primary`'s name until #2444, is still accepted) chooses the lane a registration is made in where the realm offers both (#643): its handle, its algorithms and its exclude list. `algorithms: classical` (#944) arms a registration with the classical algorithms only, the retry `fallback.classical` says may be offered after an ML-DSA-first registration failed on the device; refused (400) where the realm forbids a classical passkey.\n\nThe door of the sign-in surface's `POST /authn/webauthn`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`lane`:"primary"}}}},
    `x-mirrors`:"POST /authn/webauthn"
  })
op `passkeyStepOptions`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `key`?: EmptyTextOrStringMin1Max4096Matchinga5aa8a2;
    `lane`?: post_authn_api_mfa__id__webauthn_options_b_application_json_lane_h49;
    `algorithms`?: post_authn_api_mfa__id__webauthn_options_b_application_json_algorithms_h51
  },
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc132,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc132,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc132,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc132,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc132,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/webauthn",
  "post",
  #{
    `operationId`:"finishPasskeyStep",
    `tags`:#["Sign-in"],
    `summary`:"Verifies the passkey step's ceremony and finishes the step",
    `description`:"A registration where the step enrols a key, an assertion otherwise — decided by the step, not the body.\n\nThe door of the sign-in surface's `POST /authn/webauthn`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`credential`:"{}"}}}},
    `x-mirrors`:"POST /authn/webauthn"
  })
op `finishPasskeyStep`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {@js(#{`maxLength`:65536}) `credential`?: string},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/setup/totp",
  "post",
  #{
    `operationId`:"beginAppEnrolment",
    `tags`:#["Sign-in"],
    `summary`:"Begins enrolling an authenticator app at the set-up step",
    `description`:"The next step is the set-up page again, drawing the secret.\n\nThe door of the sign-in surface's `POST /authn/mfa-setup`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/mfa-setup"
  })
op `beginAppEnrolment`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/setup/confirm",
  "post",
  #{
    `operationId`:"confirmAppEnrolment",
    `tags`:#["Sign-in"],
    `summary`:"Confirms an authenticator app with its first code",
    `description`:"Rate limited; on success a session of two factors.\n\nThe door of the sign-in surface's `POST /authn/mfa-setup`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`code`:"000000"}}}},
    `x-mirrors`:"POST /authn/mfa-setup"
  })
op `confirmAppEnrolment`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithMaxLengthCode,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/setup/webauthn",
  "post",
  #{
    `operationId`:"beginKeyEnrolment",
    `tags`:#["Sign-in"],
    `summary`:"Chooses a passkey at the set-up step",
    `description`:"The next step is the passkey page's registration.\n\nThe door of the sign-in surface's `POST /authn/mfa-setup`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/mfa-setup"
  })
op `beginKeyEnrolment`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/skip",
  "post",
  #{
    `operationId`:"ignoreOffer",
    `tags`:#["Sign-in"],
    `summary`:"Ignores an offered second factor (#246)",
    `description`:"Only where the step was offered rather than required: the sign-in finishes on the password.\n\nThe door of the sign-in surface's `POST /authn/mfa-setup`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/mfa-setup"
  })
op `ignoreOffer`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/post-login/register",
  "post",
  #{
    `operationId`:"registerPostLoginPasskey",
    `tags`:#["Sign-in"],
    `summary`:"Chooses to register the passkey a post-login activity asks for",
    `description`:"The next step is the passkey page's registration, offering ML-DSA only; the key has no role (#1135). Its finish starts the session the sign-in was held for. Where the realm can no longer enrol an ML-DSA passkey the session starts without it (STS-AUTHN-0475).\n\nThe door of the sign-in surface's `POST /authn/post-login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/post-login"
  })
op `registerPostLoginPasskey`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;


// #2009 P2: THE POST-LOGIN MAIL-ENCRYPTION ACTIVITY'S ACTS
// (`authn.ts`'s `postLoginMailAct()`).
@endpoint("/authn-api/mfa/{id}/post-login/mail",
  "post",
  #{
    `operationId`:"answerPostLoginMail",
    `tags`:#["Sign-in"],
    `summary`:"Moves the person's mail encryption to a post-quantum key, as a post-login activity asks",
    `description`:"The mail-encryption activity (#2009). `openpgp-challenge` issues the OpenPGP registration challenge, kept on the step and drawn by its page (`postLogin.mail.challenge`), and the next step is the page again. `openpgp-register` takes the signed challenge (`signed`, from `gpg --clearsign`) and the public key (`publicKey`): the proof of possession and every rule are the OpenPGP registration's, and the key's encryption key must be one of RFC 9980's ML-KEM composites (STS-OPENPGP-0033); the classical key it replaces is kept beside it, and published with it, for the profile's `mailKeepClassical` days. `smime-register` takes an uploaded certificate (`certificate`, PEM or base64 DER) whose key must be ML-KEM (STS-AUTHN-0600) and which names the entry's address. A kind the step does not offer is refused (STS-AUTHN-0601), and so is this act at another activity's step (STS-AUTHN-0602). Done, mail to the person is encrypted with the new key and the session the sign-in was held for starts; where the realm can take nothing the step offered any more, it starts without it (STS-AUTHN-0603).\n\nThe door of the sign-in surface's `POST /authn/post-login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`act`:"openpgp-challenge"}}}},
    `x-mirrors`:"POST /authn/post-login"
  })
op `answerPostLoginMail`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"What the person does: ask for the OpenPGP challenge, register an OpenPGP key, or upload an S/MIME certificate."}) `act`: "openpgp-challenge" | "openpgp-register" | "smime-register";
    @js(#{`maxLength`:65536,`description`:"`openpgp-register`: the public key, ASCII-armored."}) `publicKey`?: string;
    @js(#{`maxLength`:16384,`description`:"`openpgp-register`: the challenge as `gpg --clearsign` signed it."}) `signed`?: string;
    @js(#{`maxLength`:65536,`description`:"`smime-register`: the ML-KEM certificate, PEM or base64 DER."}) `certificate`?: string
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;

// #2009 P3: THE POST-LOGIN PIV RE-ISSUE'S ACTS
// (`authn.ts`'s `postLoginPivAct()`).
@endpoint("/authn-api/mfa/{id}/post-login/piv",
  "post",
  #{
    `operationId`:"answerPostLoginPiv",
    `tags`:#["Sign-in"],
    `summary`:"Enrols new PIV slot certificates, as a post-login activity asks",
    `description`:"The PIV certificate re-issue (#2009). `piv-enrol` takes one due slot (`slot`: 9a, 9c, 9d or 9e) and the three texts of the PIV enrolment form: the certificate request the card signed (`csr`, from `ykman piv certificates request`), the slot's attestation certificate (`slotPem`, `ykman piv keys attest`) and the f9 certificate (`attestationPem`). The certificate is issued by this realm's EST Issuing CA with the step's person as the caller, every rule the form's (the profile in `est.allowedProfiles`, the attestation, the identity rule); it is kept on the step with its chain and the `ykman piv certificates import` command, drawn by its page (`postLogin.piv.issued`), and the next step is the page again. The certificate it replaces is revoked (`superseded`) when the new one is first used to sign in, not now. A slot the step does not ask for is refused (STS-AUTHN-0620), and one whose profile the realm no longer enrols (STS-AUTHN-0621). `piv-continue`, once every due slot has a new certificate, finishes the activity and starts the session the sign-in was held for (STS-AUTHN-0622 before). Where the realm enrols no profile the step asked for any more, the session starts without it (STS-AUTHN-0623); this act at another activity's step is refused (STS-AUTHN-0602).\n\nThe door of the sign-in surface's `POST /authn/post-login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`act`:"piv-continue"}}}},
    `x-mirrors`:"POST /authn/post-login"
  })
op `answerPostLoginPiv`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"What the person does: enrol one slot's certificate, or go on once every slot has one."}) `act`: "piv-enrol" | "piv-continue";
    @js(#{`description`:"`piv-enrol`: the slot, 9a, 9c, 9d or 9e."}) `slot`?: "9a" | "9c" | "9d" | "9e";
    @js(#{`maxLength`:32768,`description`:"`piv-enrol`: the certificate request the card signed, PEM."}) `csr`?: string;
    @js(#{`maxLength`:32768,`description`:"`piv-enrol`: the slot's attestation certificate, PEM."}) `slotPem`?: string;
    @js(#{`maxLength`:32768,`description`:"`piv-enrol`: the f9 attestation certificate, PEM."}) `attestationPem`?: string
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;


@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/roles",
  "post",
  #{
    `operationId`:"chooseRoles",
    `tags`:#["Sign-in"],
    `summary`:"Chooses the dynamic roles to use for this sign-in",
    `description`:"The role step (#1072): the dynamic selectable roles ticked, by name, from those the step offered. The choice is held against the step's own offer — never what the browser says was offered — and against each role's eligibility policy now: a role not offered (STS-XACML-0325), two of one exclusive group (0326), a required role left out (0327) or a role no longer eligible (0328) is refused, and the step is drawn again. Accepted, the session the sign-in was held for starts with the choice on it, for the application this sign-in is for. An empty list chooses none, where no role offered is required.\n\nThe door of the sign-in surface's `POST /authn/roles`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`roles`:#["oncall"]}}}},
    `x-mirrors`:"POST /authn/roles"
  })
op `chooseRoles`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`maxItems`:50}) `roles`?: (EmptyTextOrStringMin1Max256)[]
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;


@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/terms",
  "post",
  #{
    `operationId`:"answerTerms",
    `tags`:#["Sign-in"],
    `summary`:"Accepts or declines new terms after signing in",
    `description`:"The terms step (#1395): a person whose recorded acceptance names an older terms or privacy-notice version than the one required now is asked, after signing in and before the session starts, to accept the new one (`selfService.reacceptance`, off by default). `accept` true records the versions the step showed, when they are still the versions required; a version raised while the page was open writes nothing and draws the step again with the new one. `accept` false records nothing, starts no session, and sends the person back to the sign-in screen with a sentence saying why. An acceptance that could not be recorded leaves the step to answer again (409).\n\nThe door of the sign-in surface's `POST /authn/terms`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The acceptance could not be recorded; the step stays, to answer again.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`accept`:true}}}},
    `x-mirrors`:"POST /authn/terms"
  })
op `answerTerms`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"Whether the person accepts the versions the step showed."}) `accept`: boolean
  },
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/post-login/skip",
  "post",
  #{
    `operationId`:"skipPostLoginActivity",
    `tags`:#["Sign-in"],
    `summary`:"Puts a post-login activity off",
    `description`:"For the profile's `snoozeDays`; the held session starts. Refused (400) once the allotted time since the first invitation has passed (STS-AUTHN-0474).\n\nThe door of the sign-in surface's `POST /authn/post-login`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/post-login"
  })
op `skipPostLoginActivity`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/email/send",
  "post",
  #{
    `operationId`:"sendEmailedFactor",
    `tags`:#["Sign-in"],
    `summary`:"Mails a code or a sign-in link for the step (#64)",
    `description`:"To the person's verified address only; a resend replaces the last. `next: stay` with `notice: resent` where it went. A link's binding cookie is set on this answer.\n\nThe door of the sign-in surface's `POST /authn/email-code, /authn/email-link`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`kind`:"code"}}}},
    `x-mirrors`:"POST /authn/email-code, /authn/email-link"
  })
op `sendEmailedFactor`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {`kind`: "code" | "link"},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/mfa/{id}/email/code",
  "post",
  #{
    `operationId`:"checkEmailedCode",
    `tags`:#["Sign-in"],
    `summary`:"Checks an emailed code",
    `description`:"Once for the cluster, a bounded number of wrong codes per step, rate limited as the one-time code is.\n\nThe door of the sign-in surface's `POST /authn/email-code`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`code`:"000000"}}}},
    `x-mirrors`:"POST /authn/email-code"
  })
op `checkEmailedCode`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithMaxLengthCode,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

@endpoint("/authn-api/mfa/{id}/email-link/open",
  "post",
  #{
    `operationId`:"spendEmailedLink",
    `tags`:#["Sign-in"],
    `summary`:"Spends a mailed sign-in link: its Continue button",
    `description`:"Only in the browser that asked for the link (the `sts_email_binding` cookie). Opening the link spends nothing.\n\nThe door of the sign-in surface's `POST /authn/email-link/open`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`t`:"noSuchLinkTokenExample"}}}},
    `x-mirrors`:"POST /authn/email-link/open"
  })
op `spendEmailedLink`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {`t`?: EmptyTextOrStringMin1Max4096Matchinga5aa8a2},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/mfa/{id}/start-over",
  "post",
  #{
    `operationId`:"startOver",
    `tags`:#["Sign-in"],
    `summary`:"Leaves a sign-in step and starts the sign-in over",
    `description`:"Every second-factor, set-up and emailed-factor page's Start over button. The step is ended with whatever it held (an emailed code, a link, an enrolment in progress), no session is started and no factor is counted, and the pending sign-in the step was minted from is put back under its id, so the request it carries completes after the person signs in again. `next: redirect` to the sign-in screen; a step that has already ended is refused (400).\n\nThe door of the sign-in surface's `POST /authn/totp, /authn/webauthn, /authn/backup-code, /authn/password-factor, /authn/mfa-setup, /authn/email-code, /authn/email-link, /authn/email-link/open`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The second-factor or emailed-factor step's id: a bearer capability, as the `mfa` its page was opened with.",
        `schema`:null,
        `example`:"noSuchStepExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/totp, /authn/webauthn, /authn/backup-code, /authn/password-factor, /authn/mfa-setup, /authn/email-code, /authn/email-link, /authn/email-link/open"
  })
op `startOver`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/wallet",
  "get",
  #{
    `operationId`:"getWalletStart",
    `tags`:#["Sign-in"],
    `summary`:"What a wallet sign-in's start page needs",
    `description`:"Takes the start page's query — `authn` (a pending sign-in) or `mfa` (a second-factor step), `siop=1` for a self-issued ID Token, `enrol=1` to enrol one from a session (with `login_hint` naming which of the browser's accounts, and `did_act` one of a published DID's wallet acts, #1291) — and answers what is being started and `csrf`, after the refusals a start would meet. It creates nothing.\n\nThe door of the sign-in surface's `GET /authn/wallet`.",
    `parameters`:#[
      #{
        `name`:"authn",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A pending sign-in.",
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"mfa",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A second-factor step."
      },
      #{
        `name`:"siop",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"`1` for a self-issued ID Token rather than a presentation."
      },
      #{
        `name`:"enrol",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"`1` to enrol a key from a session rather than to sign in."
      },
      #{
        `name`:"login_hint",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which of this browser's accounts an enrolment is for."
      },
      #{
        `name`:"did_act",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A published DID's wallet act, on an enrolment (#1291)."
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/wallet"
  })
op `getWalletStart`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:4096}]}}) `parameters/0/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:4096}]}}) `parameters/1/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`enum`:#["1"]}]}}) `parameters/2/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`enum`:#["1"]}]}}) `parameters/3/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:4096}]}}) `parameters/4/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:4096}]}}) `parameters/5/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/400/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/401/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/403/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/404/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/409/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/410/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/500/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  `responses/503/content/application~1json/schema`: WithOkCsrfUiLocalesEtc92,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

  

  

  

  

  

@js(#{`minLength`:1,`maxLength`:2048,`format`:"uri"}) @hoisted scalar post_authn_api_wallet_b_application_json_wallet_v1_h76 extends string;
  

@hoisted union post_authn_api_wallet_b_application_json_wallet_h77 {
    EmptyText,
    post_authn_api_wallet_b_application_json_wallet_v1_h76
  }

  

  

  

  

@endpoint("/authn-api/wallet",
  "post",
  #{
    `operationId`:"startWalletSignIn",
    `tags`:#["Sign-in"],
    `summary`:"Starts a wallet sign-in",
    `description`:"An OpenID4VP request bound to the pending sign-in (or the step, or the enrolment) and to this browser by the `sts_wallet_binding` cookie this answer sets; `go` names the wait page.\n\nThe door of the sign-in surface's `GET /authn/wallet`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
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
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`authn`:"noSuchSignInExample"}}}},
    `x-mirrors`:"GET /authn/wallet"
  })
op `startWalletSignIn`(`parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `authn`?: EmptyTextOrStringMin1Max4096;
    `mfa`?: EmptyTextOrStringMin1Max4096;
    `enrol`?: EmptyTextOr1;
    `siop`?: EmptyTextOr1;
    `wallet`?: post_authn_api_wallet_b_application_json_wallet_h77;
    `login_hint`?: EmptyTextOrStringMin1Max4096;
    `did_act`?: EmptyTextOrStringMin1Max4096
  },
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/410/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/wallet/{state}",
  "get",
  #{
    `operationId`:"getWalletWait",
    `tags`:#["Sign-in"],
    `summary`:"What the wallet sign-in's wait page draws",
    `description`:"For the browser that started the transaction only: the Digital Credentials API request, the same-device link (`sameDevice`: the request under the scheme a wallet app registers for, `oid4vp.walletInvocation`), a configured web wallet's link (`webWallet`, or empty), the QR code's text where `oid4vp.signInCrossDevice` offers it, the seconds left and the poll's interval, and `csrf`.\n\nThe door of the sign-in surface's `GET /authn/wallet/wait`.",
    `parameters`:#[
      #{
        `name`:"state",
        `in`:"path",
        `required`:true,
        `description`:"The wallet sign-in's transaction: a bearer capability, answered to this browser only (its `sts_wallet_binding` cookie).",
        `schema`:null,
        `example`:"noSuchWalletStateExample"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/wallet/wait"
  })
op `getWalletWait`(`parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/400/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/401/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/403/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/404/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/409/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/410/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/500/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  `responses/503/content/application~1json/schema`: WithOkCsrfUiLocalesEtc9,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

  

  

  

  

  

@endpoint("/authn-api/wallet/{state}/status",
  "post",
  #{
    `operationId`:"walletStatus",
    `tags`:#["Sign-in"],
    `summary`:"Whether the wallet has answered, and the sign-in once it has",
    `description`:"The poll: `wait` until the wallet has answered, then the sign-in finished in this request — once, in the browser that started it, with the right `response_code` where one is carried.\n\nThe door of the sign-in surface's `GET /authn/wallet/wait`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"state",
        `in`:"path",
        `required`:true,
        `description`:"The wallet sign-in's transaction: a bearer capability, answered to this browser only (its `sts_wallet_binding` cookie).",
        `schema`:null,
        `example`:"noSuchWalletStateExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`authn`:"noSuchSignInExample"}}}},
    `x-mirrors`:"GET /authn/wallet/wait"
  })
op `walletStatus`(`parameters/0/schema`: string,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `authn`?: EmptyTextOrStringMin1Max4096;
    `mfa`?: EmptyTextOrStringMin1Max4096;
    `enrol`?: EmptyTextOr12;
    `response_code`?: EmptyTextOrStringMin1Max4096
  },
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/410/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

  

  

  

  

@js(#{`maxLength`:1048576}) @hoisted scalar post_authn_api_wallet__state__dc_api_b_application_json_response_v0_h112 extends string;
  

@js(#{`$open`:true}) @hoisted model post_authn_api_wallet__state__dc_api_b_application_json_response_v1_h113 {@js(#{`maxLength`:200}) `protocol`: string; `data`: unknown}

@hoisted union post_authn_api_wallet__state__dc_api_b_application_json_response_h114 {
    post_authn_api_wallet__state__dc_api_b_application_json_response_v0_h112,
    post_authn_api_wallet__state__dc_api_b_application_json_response_v1_h113
  }

@endpoint("/authn-api/wallet/{state}/dc-api",
  "post",
  #{
    `operationId`:"answerWalletDcApi",
    `tags`:#["Sign-in"],
    `summary`:"The Digital Credentials API's answer",
    `description`:"The DigitalCredential `navigator.credentials.get()` answered, from a page on this service's own origin: decrypted where the request asked for `dc_api.jwt`, verified with `origin:<origin>` as the audience, answered once, and the sign-in finished in this request.\n\nThe door of the sign-in surface's `GET /authn/wallet/wait`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"state",
        `in`:"path",
        `required`:true,
        `description`:"The wallet sign-in's transaction: a bearer capability, answered to this browser only (its `sts_wallet_binding` cookie).",
        `schema`:null,
        `example`:"noSuchWalletStateExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`authn`:"noSuchSignInExample",`response`:"{}"}}}},
    `x-mirrors`:"GET /authn/wallet/wait"
  })
op `answerWalletDcApi`(`parameters/0/schema`: string,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `authn`?: EmptyTextOrStringMin1Max4096;
    `mfa`?: EmptyTextOrStringMin1Max4096;
    `enrol`?: EmptyTextOr12;
    `response`?: post_authn_api_wallet__state__dc_api_b_application_json_response_h114
  },
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/410/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc17,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/logout",
  "get",
  #{
    `operationId`:"getSignOut",
    `tags`:#["Sign-in"],
    `summary`:"Everything a sign-out would end",
    `description`:"The sign-out page's view, as facts and no words: every family of live session or credential this service holds for the person the browser's session names — or `username`, where naming somebody is open (a development test control) — each row with whether it can be ended and why not, and `csrf`. Refused (403) for a name that may not be used, and (401) with nobody to act on.\n\nThe door of the sign-in surface's `GET /logout`.",
    `parameters`:#[
      #{
        `name`:"username",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Whom the page is about, where naming somebody is open (development mode and `logout.anyUser`), or the caller's own name; the browser's session otherwise.",
        `example`:"nobody-example"
      },
      #{
        `name`:"account",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"With authn.multipleAccounts on (#561): one of this browser's signed-in accounts, by its key."
      },
      #{
        `name`:"login_hint",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"With authn.multipleAccounts on (#561): the account the sign-out's account step preselects."
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /logout"
  })
op `getSignOut`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:256}]}}) `parameters/0/schema`: unknown,
  @js(#{`minLength`:1,`maxLength`:600}) `parameters/1/schema`: string,
  @js(#{`maxLength`:512}) `parameters/2/schema`: string,
  `responses/200/content/application~1json/schema`: WithOkCsrfUiLocalesEtc83,
  `responses/400/content/application~1json/schema`: WithOkCsrfUiLocalesEtc83,
  `responses/401/content/application~1json/schema`: WithOkCsrfUiLocalesEtc83,
  `responses/403/content/application~1json/schema`: WithOkCsrfUiLocalesEtc83,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

  

@hoisted union post_authn_api_logout_b_application_json_scope_h144 {
    EmptyText,
    "global" | "selected"
  }

  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/logout",
  "post",
  #{
    `operationId`:"signOut",
    `tags`:#["Sign-in"],
    `summary`:"Signs out: everything, or what was ticked",
    `description`:"A `scope` of `global`, or no selection, ends everything the person holds; `select` ends those rows only, each looked up again now. The answer is the result, or the signed-out document that carries what the browser must still do.\n\nThe door of the sign-in surface's `POST /logout`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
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
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`scope`:"selected",`select`:#["no-such-row"]}}}},
    `x-mirrors`:"POST /logout"
  })
op `signOut`(`parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: {
    `scope`?: post_authn_api_logout_b_application_json_scope_h144;
    @js(#{`maxItems`:10000}) `select`?: (StringMax4096)[];
    `username`?: EmptyTextOrStringMin1Max256;
    @js(#{`minLength`:1,`maxLength`:600}) `account`?: string
  },
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/logout/accounts",
  "get",
  #{
    `operationId`:"getSignOutAccounts",
    `tags`:#["Sign-in"],
    `summary`:"Which account a sign-out is for",
    `description`:"The sign-out's account step: this browser's signed-in accounts, each by its key, names and whether it is the browser's default — never a sid — the one `login_hint` names, preselected, and `csrf`. 400 where authn.multipleAccounts is off.\n\nThe door of the sign-in surface's `GET /logout/accounts`.",
    `parameters`:#[
      #{
        `name`:"username",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Whom the page is about, where naming somebody is open (development mode and `logout.anyUser`), or the caller's own name; the browser's session otherwise."
      },
      #{
        `name`:"account",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"With authn.multipleAccounts on (#561): one of this browser's signed-in accounts, by its key."
      },
      #{
        `name`:"login_hint",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"With authn.multipleAccounts on (#561): the account the sign-out's account step preselects.",
        `example`:"nobody-example"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /logout/accounts"
  })
op `getSignOutAccounts`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:256}]}}) `parameters/0/schema`: unknown,
  @js(#{`minLength`:1,`maxLength`:600}) `parameters/1/schema`: string,
  @js(#{`maxLength`:512}) `parameters/2/schema`: string,
  `responses/200/content/application~1json/schema`: WithOkCsrfUiLocalesEtc8,
  `responses/400/content/application~1json/schema`: WithOkCsrfUiLocalesEtc8,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/logout/accounts",
  "post",
  #{
    `operationId`:"chooseSignOutAccount",
    `tags`:#["Sign-in"],
    `summary`:"Chooses the account to sign out, or every account",
    `description`:"An account's key answers `next: inventory` and the address of that person's sign-out page; `all` signs every account in this browser out — each person's own global sign-out — and answers as `POST /authn-api/logout` does. 409 for an account no longer signed in here.\n\nThe door of the sign-in surface's `POST /logout/accounts`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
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
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`account`:"name:nobody-example"}}}},
    `x-mirrors`:"POST /logout/accounts"
  })
op `chooseSignOutAccount`(`parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: WithMinLengthMaxLengthAccount,
  `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc12,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/accounts",
  "get",
  #{
    `operationId`:"getAccountChoice",
    `tags`:#["Sign-in"],
    `summary`:"The accounts a sign-in may continue as",
    `description`:"The account picker's view: this browser's signed-in accounts and the signed-out ones it remembers — each by its key, names, state and times, never a sid — whether Use another account is open, and the protocol's own rows; and `csrf`. 503 with Retry-After where the browser's account set, or a session it lists, could not be read.\n\nThe door of the sign-in surface's `GET /authn/accounts`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /authn/accounts"
  })
op `getAccountChoice`(`parameters/0/schema`: SignInId,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `csrf`?: string;
    `uiLocales`?: string;
    `preferredLanguage`?: WithValuePopulated;
    `view`?: {
      `id`?: string;
      `base`?: string;
      `protocol`?: string;
      `application`?: string;
      `reason`?: string;
      `accounts`?: (WithKeySubUsernameEtc9)[];
      `another`?: {`open`?: boolean};
      `max`?: numeric;
      `details`?: (WithLabelValueNote)[]
    }
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/accounts/select",
  "post",
  #{
    `operationId`:"selectAccount",
    `tags`:#["Sign-in"],
    `summary`:"Continues as one of this browser's accounts",
    `description`:"The account is checked again: its session must still be live in this browser, and a demand for two factors it does not meet sends the person to sign in again as that account. A signed-out account goes to the sign-in with its name filled in. Every selection rotates the sts_accounts handle. 503 with Retry-After where the browser's accounts could not be read.\n\nThe door of the sign-in surface's `POST /authn/accounts`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`account`:"name:nobody-example"}}}},
    `x-mirrors`:"POST /authn/accounts"
  })
op `selectAccount`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithMinLengthMaxLengthAccount,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/accounts/another",
  "post",
  #{
    `operationId`:"useAnotherAccount",
    `tags`:#["Sign-in"],
    `summary`:"Signs in as another account",
    `description`:"The sign-in the picker stood in front of, with nothing filled in; refused while every place the browser has is a signed-in account.\n\nThe door of the sign-in surface's `POST /authn/accounts`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{}}}},
    `x-mirrors`:"POST /authn/accounts"
  })
op `useAnotherAccount`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: {},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/pending/{id}/accounts/forget",
  "post",
  #{
    `operationId`:"forgetAccount",
    `tags`:#["Sign-in"],
    `summary`:"Forgets a signed-out account",
    `description`:"Only an account that signed out in this browser; a signed-in one is signed out at /logout. No session is touched.\n\nThe door of the sign-in surface's `POST /authn/accounts`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending sign-in's id: a bearer capability, as the `authn` the screen was opened with.",
        `schema`:null,
        `example`:"noSuchSignInExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`account`:"name:nobody-example"}}}},
    `x-mirrors`:"POST /authn/accounts"
  })
op `forgetAccount`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  `requestBody/content/application~1json/schema`: WithMinLengthMaxLengthAccount,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@endpoint("/authn-api/accounts",
  "get",
  #{
    `operationId`:"getAccounts",
    `tags`:#["Sign-in"],
    `summary`:"The accounts this browser holds",
    `description`:"Each signed-in and remembered account of the browser's account set — key, subject, names, state, times, and whether it is the browser's default — never a sid or a token; `enabled` false and no accounts where authn.multipleAccounts is off. With it on, `anotherAccount` is where Sign in with another account starts: the user portal, asked to sign in again.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[]
  })
op `getAccounts`(`responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `enabled`?: boolean;
    `accounts`?: (WithKeySubUsernameEtc9)[];
    `max`?: numeric;
    `anotherAccount`?: string;
    `csrf`?: string
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `description`:#{`type`:"string"},
      `name`:#{`type`:"string"},
      `identifier`:#{`type`:"string"},
      `baseUri`:#{`type`:"string"},
      `descriptions`:#{`type`:"array", `items`:#{`type`:"object", `additionalProperties`:false, `properties`:#{`tag`:#{`type`:"string"}, `text`:#{`type`:"string"}}}}
    },
    `$types`:#["object","null"]
  }) @hoisted model get_authn_api_consent__id__r200_application_json_view_scopes_i_permission_h150 {}

@endpoint("/authn-api/consent/{id}",
  "get",
  #{
    `operationId`:"getConsent",
    `tags`:#["Sign-in"],
    `summary`:"What the OAuth consent screen asks",
    `description`:"The consent screen's view, as facts and no words: who is signed in, the application asking (its name and client_id), each scope outstanding and the permission it resolves to, each RFC 9396 authorization detail member by member, the limits a person may lower, what was already agreed, and the request's own parameters — and `csrf`. Refused (400) where nothing is pending under the id, or the browser's session is not the person it was asked of.\n\nThe door of the sign-in surface's `GET /oauth2/consent`.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending consent's id: a bearer capability, as the `consent` the consent screen was opened with, answered only to the browser whose session is the person asked.",
        `schema`:null,
        `example`:"noSuchConsentExample"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-mirrors`:"GET /oauth2/consent"
  })
op `getConsent`(`parameters/0/schema`: SignInId,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `csrf`?: string;
    `uiLocales`?: string;
    `preferredLanguage`?: WithValuePopulated;
    `view`?: {
      `consent`?: boolean;
      `username`?: string;
      `base`?: string;
      `client`?: WithIdName;
      `clientDisplay`?: NullableObject30;
      @js(#{`description`:"The host, and any port that is not the default, that the answer is sent to, or the scheme of an application's own address. Empty where the protocol names none."}) `redirectHost`?: string;
      `resources`?: (string)[];
      `lifetimeHours`?: numeric;
      `scopes`?: ({
        `scope`?: string;
        `permission`?: get_authn_api_consent__id__r200_application_json_view_scopes_i_permission_h150;
        `releasesDid`?: boolean;
        `signsIn`?: boolean;
        `descriptions`?: (WithTagText)[]
      })[];
      `authorizationDetails`?: ({
        `type`?: string;
        `description`?: string;
        `descriptions`?: (WithTagText)[];
        `resource`?: string;
        `audience`?: string;
        `members`?: ({`name`?: string; `value`?: string})[]
      })[];
      `already`?: ({`scope`?: string; `global`?: boolean; `at`?: string})[];
      `limits`?: ({
        `r`?: integer;
        `type`?: string;
        @js(#{
          `x-free-form`:"The limits member of an RFC 9396 authorization detail, as the client sent it: beyond the six members common/access_limits.ts names, every member is the API's own, under a schema an operator declared for its type.",
          `description`:"The limits member of an RFC 9396 authorization detail, as the client sent it: beyond the six members common/access_limits.ts names, every member is the API's own, under a schema an operator declared for its type."
        }) `limits`?: unknown;
        `rows`?: ({`member`?: string; `label`?: string; `value`?: string})[]
      })[];
      `attribute`?: string;
      `protocol`?: string;
      `details`?: (WithLabelValueNote)[]
    }
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkNextErrorsEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/consent/{id}",
  "post",
  #{
    `operationId`:"answerConsent",
    `tags`:#["Sign-in"],
    `summary`:"Allows or denies what the consent screen asks",
    `description`:"`action: allow` writes one oauthConsent value per scope onto the person's entry and records an RFC 9396 Allow for this one request, with any limit lowered (`lim_t0r<n>_<member>`, as the page draws them; a raised one is refused); `action: deny` records nothing. Either way the pending consent is spent and the answer names the authorization request to go back to.\n\nThe door of the sign-in surface's `POST /oauth2/consent`.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
    `parameters`:#[
      #{
        `name`:"id",
        `in`:"path",
        `required`:true,
        `description`:"The pending consent's id: a bearer capability, as the `consent` the consent screen was opened with, answered only to the browser whose session is the person asked.",
        `schema`:null,
        `example`:"noSuchConsentExample"
      },
      #{
        `name`:"X-CSRF-Token",
        `in`:"header",
        `required`:false,
        `description`:"The `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
        `schema`:null
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: `{ ok: false, errors }` — the body, the id, or the act itself.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"No Origin of this service, or no CSRF token bound to this browser's session.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `415`:#{
        `description`:"Not a JSON body.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"deny"}}}},
    `x-mirrors`:"POST /oauth2/consent"
  })
op `answerConsent`(`parameters/0/schema`: SignInId,
  `parameters/1/schema`: string,
  @js(#{
    `patternProperties`:#{
      `^lim_t0r[0-9]{1,3}_(amount|count|receiver|receiverShown|interval|notBefore|notAfter)$`:#{
        `description`:"A limit control the page drew under an RFC 9396 detail (`common/web_limits_form.ts`): a string, or a receiver's boxes as a list.",
        `oneOf`:#[
          #{`type`:"string",`maxLength`:1024},
          #{`type`:"array",`maxItems`:64,`items`:#{`type`:"string",`maxLength`:1024}}
        ]
      }
    }
  }) `requestBody/content/application~1json/schema`: {`action`: "allow" | "deny"},
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/200/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"What the act leads to. `redirect`: go to `location` with a GET. `mfa`: the second-factor step `step`, whose page is `location`. `password-change`: the forced change, at `location`. `home-cell`: send `form` as it is. `stay`: draw the page again. `refused`: `errors` says why, in English; with `location` the sign-in screen says it, and with `end` the page ends."
  }) `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc13,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkNextErrorsEtc5): void;

// TRANSACTION REPLAY PROTECTION (#2447). The doors. A sign-in screen
// presents no access token; an identifier is bound to the browser's
// sign-on session, and is created and redeemed only after the CSRF binding
// (#2491). The acts marked @transactionProtection above redeem one. The
// operation ids are this document's own.

@endpoint("/authn-api/transactions",
  "post",
  #{
    `operationId`:"postAuthnTransactions",
    `tags`:#["Sign-in"],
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
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`operation`:"postAuthnTransactionsProbe",`type`:"api"}}}}
  })
op `postAuthnTransactions`(`parameters/0/schema`: string,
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

@endpoint("/authn-api/transactions/status",
  "post",
  #{
    `operationId`:"postAuthnTransactionsStatus",
    `tags`:#["Sign-in"],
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
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`statusHandle`:"no-such-handle"}}}}
  })
op `postAuthnTransactionsStatus`(`parameters/0/schema`: string,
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

@endpoint("/authn-api/transactions/revoke",
  "post",
  #{
    `operationId`:"postAuthnTransactionsRevoke",
    `tags`:#["Sign-in"],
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
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`statusHandle`:"no-such-handle"}}}}
  })
op `postAuthnTransactionsRevoke`(`parameters/0/schema`: string,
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
@endpoint("/authn-api/transactions/probe",
  "post",
  #{
    `operationId`:"postAuthnTransactionsProbe",
    `tags`:#["Sign-in"],
    `summary`:"Redeems a transaction identifier",
    `description`:"A probe: it redeems an identifier and does nothing else, so a client can check how it handles one. The identifier is bound to the sign-on session that received it and to this one operation. It changes nothing else. Sending the same identifier again is refused. The sign-in screens do not call it.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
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
op `postAuthnTransactionsProbe`(`parameters/0/schema`: string,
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
@endpoint("/authn-api/transactions/probe-navigation",
  "post",
  #{
    `operationId`:"postAuthnTransactionsProbeNavigation",
    `tags`:#["Sign-in"],
    `summary`:"Redeems a transaction identifier bound to the sign-on session",
    `description`:"A probe of the navigation kind. The identifier is bound to this sign-on session as well as to this caller and to this one operation. It changes nothing else. Sending the same identifier again is refused. The sign-in screens do not call it.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token` — the `csrf` the page's view answered, bound to the browser's `sts_session` cookie.",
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
op `postAuthnTransactionsProbeNavigation`(`parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

// SELF-REGISTRATION (#1395). Anonymous. A refusal is English and carries
// no error code. The request stays open: the realm's creatable person
// attributes are not a fixed list. Only the POSTs redeem a transaction.

@js(#{
  `additionalProperties`: true,
  `description`: "Ceremony fields plus the person attributes this realm accepts. Administrative names are refused and are not stored."
})
model RegistrationBody {
  `username`?: string;
  `password`?: string;
  `user`?: string;
  `sn`?: string;
  `cn`?: string;
  `givenName`?: string;
  `mail`?: string;
  `email`?: string;
  `termsVersion`?: string;
  `privacyVersion`?: string;
  `marketing`?: unknown;
  `attributes`?: unknown;
  `provider`?: string;
  `id`?: string;
  `binding`?: string;
  `token`?: string;
  `subject`?: string;
  `emailVerified`?: boolean;
  `email_verified`?: boolean;
}

model RegistrationNotice {
  `required`: boolean;
  `version`?: string;
  `url`?: string;
}

model RegistrationProvider {
  `id`?: string;
  `name`?: string;
  `protocol`?: string;
}

model RegistrationDiscovery {
  `enabled`: boolean;
  `nativeRegistration`: boolean;
  `socialRegistration`: boolean;
  `identityLinking`: boolean;
  `emailVerificationRequired`: boolean;
  `additionalSteps`: boolean;
  `terms`: RegistrationNotice;
  `privacy`: RegistrationNotice;
  `marketingOffered`: boolean;
  `requiredAttributes`: string[];
  `allowedEmailDomains`: string[];
  `providers`: RegistrationProvider[];
}

model RegistrationCreated {
  `ok`: boolean;
  `status`: string;
  `verification`: "mailed" | "satisfied" | "not-required";
}

model RegistrationStatusBody {
  `ok`: boolean;
  `status`: string;
  // The arrival session's CSRF token, so the hosted page can POST.
  // Absent on a client that does not need it. Never an error code.
  `csrf`?: string;
}

model RegistrationStartBody {
  // The one address step 1 of a native registration names.
  `mail`: string;
}

model RegistrationStarted {
  `ok`: boolean;
  `message`: string;
}

model RegistrationResendBody {
  // The one address a new verification link is asked for.
  `mail`: string;
}

model RegistrationResent {
  `ok`: boolean;
  `message`: string;
}

model RegistrationRedirect {
  `ok`: boolean;
  `location`: string;
  `binding`: string;
}

@endpoint("/authn-api/register/discovery",
  "get",
  #{
    `operationId`: "getAuthnRegisterDiscovery",
    `tags`: #["Sign-in"],
    `summary`: "What self-registration offers",
    `description`: "The closed discovery document (#1395). Public. Each boolean is the master switch and that child. It names no client, secret, role, group or rate limit. It does not mint a session.",
    `responses`: #{
      `200`: #{
        `description`: "The document.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "A refusal, in English. No error code is in it.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[]
  })
op getAuthnRegisterDiscovery(
  `responses/200/content/application~1json/schema`: RegistrationDiscovery,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@endpoint("/authn-api/register/status",
  "get",
  #{
    `operationId`: "getAuthnRegisterStatus",
    `tags`: #["Sign-in"],
    `summary`: "The registration status of this ceremony",
    `description`: "The status of the person this arrival session just created (#1395). No username query. An empty status is a ceremony that has not created anyone. It does not mint a session.",
    `responses`: #{
      `200`: #{
        `description`: "The status, or empty.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "A refusal, in English. No error code is in it.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[]
  })
op getAuthnRegisterStatus(
  `responses/200/content/application~1json/schema`: RegistrationStatusBody,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/register/start",
  "post",
  #{
    `operationId`: "postAuthnRegisterStart",
    `tags`: #["Sign-in"],
    `summary`: "Start a native registration with an address",
    `description`: "Step 1 of email-first native registration (#1395). Names one address and nothing else. The answer is the same 202 whatever the address: free, held, disabled or pending. A free address is mailed a single-use link to step 2; a held one's holders are mailed a notice instead. Nothing is written to the directory and no username is reserved. Refused, before the address is looked at, while the realm has no mail provider, or has admitted selfService.maxSignupsPerHour sign-ups in the last sixty minutes. Limited per client (selfService.maxSignupsPerHourPerClient in the same rolling hour) and per address.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token`.",
    `parameters`: #[
      #{
        `name`: "X-CSRF-Token",
        `in`: "header",
        `required`: false,
        `description`: "The csrf bound to the browser's sts_session cookie.",
        `schema`: null
      }
    ],
    `responses`: #{
      `202`: #{
        `description`: "Asked. What was mailed, and to whom, is not said.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "The body is not one address, or its domain is not accepted.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `401`: #{
        `description`: "No caller the registry can bind.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `403`: #{
        `description`: "Native registration is not available (it is off, or the realm has no mail provider), or the browser is not bound.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `409`: #{
        `description`: "Registration could not be completed.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `415`: #{
        `description`: "Not a JSON body.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `429`: #{
        `description`: "Too many registration attempts.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `503`: #{
        `description`: "Too many registrations are waiting to be finished, or the registry could not be asked.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[],
    `requestBody`: #{
      `required`: true,
      `content`: #{`application/json`: #{
        `schema`: null,
        `example`: #{`mail`: "person@example.com"}
      }}
    }
  })
op postAuthnRegisterStart(
  `parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: RegistrationStartBody,
  `responses/202/content/application~1json/schema`: RegistrationStarted,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/register/native",
  "post",
  #{
    `operationId`: "postAuthnRegisterNative",
    `tags`: #["Sign-in"],
    `summary`: "Register with a password",
    `description`: "Step 2 of email-first native registration (#1395): the sign-up link's token, and the username, password and profile. Creates one person, its address the link's and verified, when native registration is on and the realm has a mail provider. Anonymous, bound to the arrival session. Does not start a session. The link is held for the submit and spent only when the person is made; a refused submit can be tried again until the link expires. A taken or reserved name, or an address that now has an account, is said. A required bot with no verifier and a risk refusal share one sentence.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token`.",
    `parameters`: #[
      #{
        `name`: "X-CSRF-Token",
        `in`: "header",
        `required`: false,
        `description`: "The csrf bound to the browser's sts_session cookie.",
        `schema`: null
      }
    ],
    `responses`: #{
      `201`: #{
        `description`: "The person was created, its address verified.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "The body, the terms, the password or the link was refused.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `401`: #{
        `description`: "No caller the registry can bind.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `403`: #{
        `description`: "Native registration is not available (it is off, or the realm has no mail provider), or the browser is not bound.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `409`: #{
        `description`: "The username is taken or reserved, the address now has an account, another submit holds the link, or registration could not be completed.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `415`: #{
        `description`: "Not a JSON body.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `429`: #{
        `description`: "Too many registration attempts.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `503`: #{
        `description`: "The registry could not be asked.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[],
    `requestBody`: #{
      `required`: true,
      `content`: #{`application/json`: #{
        `schema`: null,
        `example`: #{
          `token`: "no-such-token",
          `username`: "ada",
          `password`: "not-a-password",
          `sn`: "Lovelace",
          `cn`: "Ada Lovelace"
        }
      }}
    }
  })
op postAuthnRegisterNative(
  `parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: RegistrationBody,
  `responses/201/content/application~1json/schema`: RegistrationCreated,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/register/social/start",
  "post",
  #{
    `operationId`: "postAuthnRegisterSocialStart",
    `tags`: #["Sign-in"],
    `summary`: "Start registration at a provider",
    `description`: "Returns the provider's authorization URL when social registration is on (#1395). Anonymous. Does not create a person and does not start a session.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token`.",
    `parameters`: #[
      #{
        `name`: "X-CSRF-Token",
        `in`: "header",
        `required`: false,
        `description`: "The csrf bound to the browser's sts_session cookie.",
        `schema`: null
      }
    ],
    `responses`: #{
      `200`: #{
        `description`: "The authorization URL and its binding.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "The body was refused.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `401`: #{
        `description`: "No caller the registry can bind.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `403`: #{
        `description`: "Registration is not available, or the browser is not bound.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `409`: #{
        `description`: "Registration could not be completed.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `415`: #{
        `description`: "Not a JSON body.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `429`: #{
        `description`: "Too many registration attempts.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `503`: #{
        `description`: "The registry could not be asked.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[],
    `requestBody`: #{
      `required`: true,
      `content`: #{`application/json`: #{
        `schema`: null,
        `example`: #{`provider`: "no-such-provider"}
      }}
    }
  })
op postAuthnRegisterSocialStart(
  `parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: RegistrationBody,
  `responses/200/content/application~1json/schema`: RegistrationRedirect,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn/register/verify",
  "post",
  #{
    `operationId`: "postAuthnRegisterVerify",
    `tags`: #["Sign-in"],
    `summary`: "Follow a registration verification link",
    `description`: "Spends the same mail token the portal uses (#1395). Anonymous. Does not start a session. Allowed whenever the master switch is on.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token`.",
    `parameters`: #[
      #{
        `name`: "X-CSRF-Token",
        `in`: "header",
        `required`: false,
        `description`: "The csrf bound to the browser's sts_session cookie.",
        `schema`: null
      }
    ],
    `responses`: #{
      `200`: #{
        `description`: "The address was verified.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "The link or the body was refused.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `401`: #{
        `description`: "No caller the registry can bind.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `403`: #{
        `description`: "Registration is not available, or the browser is not bound.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `409`: #{
        `description`: "Registration could not be completed.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `415`: #{
        `description`: "Not a JSON body.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `429`: #{
        `description`: "Too many registration attempts.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `503`: #{
        `description`: "The registry could not be asked.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[],
    `requestBody`: #{
      `required`: true,
      `content`: #{`application/json`: #{
        `schema`: null,
        `example`: #{`token`: "no-such-token"}
      }}
    }
  })
op postAuthnRegisterVerify(
  `parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: RegistrationBody,
  `responses/200/content/application~1json/schema`: RegistrationStatusBody,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/authn-api/register/resend",
  "post",
  #{
    `operationId`: "postAuthnRegisterResend",
    `tags`: #["Sign-in"],
    `summary`: "Ask for a new registration verification link",
    `description`: "Mails a new verification link to a registration waiting for verification that holds the address (#1395). Anonymous. The answer is the same 202 whether the address is unknown, held by an active person, or held by a pending registration. Limited per client and per address as registration is.\n\nSent with `Content-Type: application/json`, an `Origin` of this service and `X-CSRF-Token`.",
    `parameters`: #[
      #{
        `name`: "X-CSRF-Token",
        `in`: "header",
        `required`: false,
        `description`: "The csrf bound to the browser's sts_session cookie.",
        `schema`: null
      }
    ],
    `responses`: #{
      `202`: #{
        `description`: "Asked. Whether a link was sent is not said.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `400`: #{
        `description`: "The body is not one address.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `401`: #{
        `description`: "No caller the registry can bind.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `403`: #{
        `description`: "Registration is not available, or the browser is not bound.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `409`: #{
        `description`: "Registration could not be completed.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `415`: #{
        `description`: "Not a JSON body.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `429`: #{
        `description`: "Too many registration attempts.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `503`: #{
        `description`: "The registry could not be asked.",
        `content`: #{`application/json`: #{`schema`: null}}
      },
      `default`: #{
        `description`: "A refusal or a failure.",
        `content`: #{`application/json`: #{`schema`: null}}
      }
    },
    `security`: #[],
    `requestBody`: #{
      `required`: true,
      `content`: #{`application/json`: #{
        `schema`: null,
        `example`: #{`mail`: "person@example.com"}
      }}
    }
  })
op postAuthnRegisterResend(
  `parameters/0/schema`: string,
  `requestBody/content/application~1json/schema`: RegistrationResendBody,
  `responses/202/content/application~1json/schema`: RegistrationResent,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/415/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;
}
