// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/api/account.tsp
//
// Written by hand (#1390). THE ACCOUNT API OPENAPI DOCUMENT'S SOURCE:
// `models/tools/generate.mjs` compiles it during the image build, the service
// serves the result and holds every answer to it.
//
// The reasoning below sat beside the code this replaced.
//
//
//
// ---------------------------------------------------------------------------
// WHAT `/account-api` ANSWERS, PER OPERATION AND STATUS (#1353), keyed by
// operationId. `common/response_model_kit.ts` says how a model is written;
// `tests/openapi_response_models.js` fails on an operation with none.
//
// THE ORDER IS `account_api.ts`'s `PROVIDERS`, so that a reader of one provider
// finds its models together, with its own views above them.
//
// **A POST ANSWERS IN `account-api/CLAUDE.md`'s MEMBERS** (*What an answer
// is*): `message`, `view`, `go`, `errors` with `ok: false`, `stepUp`,
// `location`, `files`. `act()` below is that shape, with the view each
// operation draws.
//
// **EVERY REFUSAL THAT CARRIES MORE THAN `{ ok, errors }` IS NAMED, STATUS BY
// STATUS.** `ctx.refuse(res, status, code, errors, extra)` answers
// `{ ok: false, errors, ...extra }`, and a status with no model takes `ERROR`,
// which has no `view`. So an operation whose refusal draws a page lists every
// status that refusal goes out on, and `answers()` keeps a 400 that has no
// extras from inheriting the 200's model (`Kit.applyModels` would otherwise).
// ---------------------------------------------------------------------------
// A number where the source does not promise a whole one: a time read back out
// of a store, a duration out of a setting.
// A value a store hands back as it was written: an ISO instant in one register,
// milliseconds in another. `Date.now()` and `toISOString()` both occur.
// A refusal, from the gate or from a handler.
// ---------------------------------------------------------------------------
// WHAT MORE THAN ONE PROVIDER'S VIEW NAMES.
// ---------------------------------------------------------------------------
// `{ page, pages, per, total }`, this API's own paging; `shared` leaves `per`
// out.
// `AdminViews.pagingJson()`, which GNAP's list shares with the console.
// `i18n.offered()`.
// `Negotiated` in `common/i18n.ts`.
// `AccountApi.localeData()`.
// A link's own page, refused: what `web_portal_runtime.ts` draws in place.
// `AccountApi`'s `getOpenApi`: closed at the top and free below it.
// ---------------------------------------------------------------------------
// `account_api.ts`'s own: the index, the document, who is signed in.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/account_overview.ts`.
// ---------------------------------------------------------------------------
// `inetorgperson.ts`'s `describe()`.
// `account_overview.ts`'s `signalsView()`: a Shared Signals event as it came.
// ---------------------------------------------------------------------------
// `portal/portal_sign_ins.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_consents.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_gnap.ts`, over `gnap_console.ts`'s `personGrantsView()`.
// ---------------------------------------------------------------------------
// `GnapGrants.finalize()`'s record, or null while the grant is not final.
// ---------------------------------------------------------------------------
// `portal/portal_mail.ts`.
// ---------------------------------------------------------------------------
// A link checked, or spent.
// ---------------------------------------------------------------------------
// `portal/portal_pseudonyms.ts`.
// ---------------------------------------------------------------------------
// `{ refused }` where the directory could not be asked at all.
// ---------------------------------------------------------------------------
// `portal/portal_owned.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_shared.ts`, over `uma/uma_owner_policy.ts`.
// ---------------------------------------------------------------------------
// `view()` answers `{ ok: false }` where the owner's document will not parse,
// and a refusal embeds that view whole; its code is a mark (#1355).
// ---------------------------------------------------------------------------
// `portal/account_password.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/account_keys.ts`.
// ---------------------------------------------------------------------------
// `keyRow()`.
// `credentials.ts`'s `keyUpgradeHistory()`.
// `refused()` is the 400 and the 500; a browser that may retry classically is a
// 400 with no view, which `view` being optional covers.
// ---------------------------------------------------------------------------
// `portal/account_mfa.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/account_signing_key.ts`.
// ---------------------------------------------------------------------------
// `{ name, mime, base64 }`: a file saved once, never on a URL (`files`).
// A TLS client certificate's (`kind`, `issued`) or a signing key's (the
// rest); `files` on both.
// ---------------------------------------------------------------------------
// `portal/portal_certificates.ts`, over `common/cert_enrollment.ts`.
// ---------------------------------------------------------------------------
// `publicRecord()`.
// The statuses `core.refuse()` writes, each of which `made.status` can carry.
// An ACME key's `hmacKey` or a SCEP `challenge`, shown once.
// ---------------------------------------------------------------------------
// `portal/portal_app_passwords.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_kerberos.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_delegate.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_self_issued.ts`, over `oid4vc/siop.ts` and `person_did.ts`.
// ---------------------------------------------------------------------------
// `person_did.ts`'s `list()`. A version's `authorizedBy` is one of the records
// its writers keep: the wallet's or the current key's proof, or a person's act.
// A DID this realm hosts is deactivated through `didAct()`, whose answer
// carries the page's `view`; any other subject answers the message alone.
// Free-form takes null too, which `Kit.nullable()`'s `oneOf` would refuse
// as matching both of its arms.
// ---------------------------------------------------------------------------
// `portal/portal_wallet.ts`.
// ---------------------------------------------------------------------------
// `vc_offers.ts`'s `buildCredentialOffer()`: OpenID4VCI 1.0 section 4.1.1, with
// the one grant this service puts in it.
// Beside the list after a POST, so the code never reaches a URL.
// ---------------------------------------------------------------------------
// `portal/portal_devices.ts`, over `common/devices.ts`.
// ---------------------------------------------------------------------------
// `attestation_revocation.ts`'s `verdictOf()`, on a downgraded key.
// `DeviceKey` in `common/devices.ts`, one value of `stsDeviceKey`.
// By `kind`: an X.509 certificate's facts, a public JWK, or a passkey's name.
// `Devices.view()`.
// A key proved: 201, which `operation.responses['200']` also has to name or the
// document would keep the builder's bare object there.
// ---------------------------------------------------------------------------
// `portal/portal_ciba.ts`.
// ---------------------------------------------------------------------------
// What a sign-in again asks for. `maxAge` only where a connection wants a
// recent one (`portal_connected_accounts.ts`).
// `?stepup=` and `?gnapstepup=` answer this alone.
// ---------------------------------------------------------------------------
// `portal/portal_access_requests.ts`, over `authzen_access_request.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_device.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_claim_sources.ts`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/portal_connected_accounts.ts`.
// ---------------------------------------------------------------------------
// `{ ok: false, stepUp }` IS A 200 here: the connection is not refused, the
// browser is sent to sign in again and comes back.
// ---------------------------------------------------------------------------
// `portal/account_activation.ts`: nobody is signed in, and the link's step
// decides which of these a view carries (`setupView()`, `keyView()`,
// `refusedView()`, `finish()`, `afterKey()`).
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// `portal/account_reset.ts`.
// ---------------------------------------------------------------------------

import "../lib/api_lib.tsp";
import "./common.tsp";

using IyaSts.ApiLib;
using IyaSts.Api.Common;

@apiDocument(#{
  `x-iya-every-operation`:#[#{`name`:"DPoP",`in`:"header",`required`:false,`schema`:#{`type`:"string"},`description`:"RFC 9449: the proof of possession for the DPoP-bound access token, which `Authorization: DPoP <token>` requires."},#{`name`:"X-Requested-With",`in`:"header",`required`:false,`schema`:#{`type`:"string"},`description`:"Added by an Android WebView, naming the application that hosts the page. This API reads nothing in it."}],
  `openapi`:"3.1.0",
  `info`:#{
    `title`:"Iya-STS Account API",
    `version`:"0.0.0",
    `description`:"The user portal's API: everything a person can see and do about their own account in this trust realm. The person is ALWAYS the access token's subject — no operation takes a username, an id or a DN naming whose account it is. A token is obtained by the authorization code flow with PKCE (S256) as the public client `sts-user-portal`, with `resource` set to this API, and is DPoP-bound (RFC 9449): send it as `Authorization: DPoP <token>` with a `DPoP` proof carrying `ath`. It stops working when the sign-on session it was issued on ends. The few operations marked `x-access: link` take no token: they spend the single-use secret of an activation or reset link they carry."
  },
  `servers`:#[#{`url`:""}],
  `tags`:#[
    #{`name`:"API"},
    #{`name`:"Overview"},
    #{`name`:"Applications"},
    #{`name`:"Security activity"},
    #{`name`:"Recent sign-ins"},
    #{`name`:"Consents"},
    #{`name`:"GNAP grants"},
    #{`name`:"Email"},
    #{`name`:"Forgotten password"},
    #{`name`:"Sign-in names"},
    #{`name`:"Resources I own"},
    #{`name`:"Sharing"},
    #{`name`:"Password"},
    #{`name`:"Passkeys"},
    #{`name`:"Authenticator app"},
    #{`name`:"Signing keys"},
    #{`name`:"Certificates"},
    #{`name`:"App passwords"},
    #{`name`:"Kerberos"},
    #{`name`:"Who may act for you"},
    #{`name`:"Self-issued IDs"},
    #{`name`:"Wallet"},
    #{`name`:"Devices"},
    #{`name`:"Sign-in requests"},
    #{`name`:"Approval tasks"},
    #{`name`:"Notifications"},
    #{`name`:"Agent hosts"},
    #{`name`:"Access requests"},
    #{`name`:"Request access"},
    #{`name`:"Sign in a device"},
    #{`name`:"Claim sources"},
    #{`name`:"Connected accounts"},
    #{`name`:"Activation"},
    #{`name`:"Password reset link"},
    #{`name`:"Transactions"}
  ],
  `components`:#{
    `securitySchemes`:#{
      `portal`:#{
        `type`:"oauth2",
        `description`:"The authorization code flow with PKCE as a public client; every token DPoP-bound (RFC 9449).",
        `flows`:#{
          `authorizationCode`:#{
            `authorizationUrl`:"/oauth2/authorize",
            `tokenUrl`:"/oauth2/token",
            `scopes`:#{`account:manage`:"Read and manage your own account.",`account:read`:"Read your own account and change nothing: what the portal signs in with, taken by every GET (#2168).",`ssh:certificate`:"List, issue and revoke your own SSH user certificates, and nothing else of your account."}
          }
        }
      }
    }
  },
  `x-iya-doc`:"account"
})
namespace IyaSts.Api.Account {
  

@endpoint("/account-api",
  "get",
  #{
    `operationId`:"getIndex",
    `tags`:#["API"],
    `summary`:"Lists every operation of this API",
    `description`:"Each operation's method, path, access and the portal page or form it is the door of. The portal reads it to know which operation a form goes to.",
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
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"public"
  })
op `getIndex`(`responses/200/content/application~1json/schema`: {
    `api`?: string;
    `document`?: string;
    `operations`?: ({
      `method`?: string;
      `path`?: string;
      `operationId`?: string;
      `tag`?: string;
      `access`?: string;
      `mirrors`?: NullableString;
      `summary`?: string;
      `query`?: (string)[];
      @js(#{`description`:"The transaction this operation redeems, or null when it redeems none. api names the caller. navigation also names the sign-on session."}) `transaction`?: AccountTransactionIndex | null
    })[]
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/openapi.json",
  "get",
  #{
    `operationId`:"getOpenApi",
    `tags`:#["API"],
    `summary`:"This API's OpenAPI 3.1 document",
    `description`:"Built from the operation table at the moment it is asked, for the realm it is asked in. It carries no secret.",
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
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"public"
  })
op `getOpenApi`(`responses/200/content/application~1json/schema`: {
    `openapi`?: string;
    `info`?: WithTitleVersionDescription;
    `servers`?: ({`url`?: string})[];
    `tags`?: ({`name`?: string})[];
    @js(#{
      `x-free-form`:"The inside of an OpenAPI document (its paths and components): a statement about this API in OpenAPI's own vocabulary, whose every model is stated at the operation it describes.",
      `x-free-form-kind`:"openapi",
      `description`:"The inside of an OpenAPI document (its paths and components): a statement about this API in OpenAPI's own vocabulary, whose every model is stated at the operation it describes."
    }) `paths`?: unknown;
    @js(#{
      `x-free-form`:"The inside of an OpenAPI document (its paths and components): a statement about this API in OpenAPI's own vocabulary, whose every model is stated at the operation it describes.",
      `x-free-form-kind`:"openapi",
      `description`:"The inside of an OpenAPI document (its paths and components): a statement about this API in OpenAPI's own vocabulary, whose every model is stated at the operation it describes."
    }) `components`?: unknown
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@endpoint("/account-api/me",
  "get",
  #{
    `operationId`:"getMe",
    `tags`:#["API"],
    `summary`:"Who is signed in, and what every page is drawn with",
    `description`:"The person (from the token, never the request), the realm, the language data — the negotiation, the portal's catalogs and the locales offered — and the build. The portal draws its frame from it.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person"
  })
op `getMe`(`responses/200/content/application~1json/schema`: {
    `user`?: {
      `username`?: string;
      `sub`?: string;
      `name`?: string;
      `email`?: string;
      `photo`?: string
    };
    `realm`?: {`id`?: string; `prefix`?: string};
    `client`?: string;
    `expiresAt`?: NullableNumber;
    `mode`?: string;
    `locale`?: WithNegotiatedDescriptionCatalogsEtc4;
    `version`?: WithVersionBuildInfo;
    @js(#{
      `description`:"Which directory values the portal draws masked in this realm (ASVS 5.0.0 14.2.6): `on` is `security.maskSensitiveValues`, and `attributes` the lower-cased names — the model's defaults and the custom attributes marked masked. Presentation only: every answer of this API carries the whole value, and Show reveals it with no audit row, since it is the person's own."
    }) `masking`?: {`on`: boolean; `attributes`: (string)[]};
    @js(#{
      `description`:"Which portal pages, Tokens and keys tabs, and cards this realm offers this person (#2446, #2452). Each member is present. False drops that page, tab or card. A page or tab that is how a credential already held is removed stays true while they hold one, unless an administrator has turned that page off (portalPages): off hides it even then. On does not bring back a page a protocol switch has turned off. Absent, the portal draws the whole column. `waiting` is how many requests wait for the person on a tab of Agents, absent where it could not be read."
    }) `offers`?: {
      `pages`?: {
        `overview`?: boolean;
        `applications`?: boolean;
        `signals`?: boolean;
        `signIns`?: boolean;
        `consents`?: boolean;
        `gnap`?: boolean;
        `email`?: boolean;
        `pseudonyms`?: boolean;
        `claimLanguages`?: boolean;
        `selfService`?: boolean;
        `ownedRoles`?: boolean;
        `ownedGroups`?: boolean;
        `ownedServiceAccounts`?: boolean;
        `ownedApplications`?: boolean;
        `shared`?: boolean;
        `sharedWithMe`?: boolean;
        `password`?: boolean;
        `keys`?: boolean;
        `tokensAndKeys`?: boolean;
        `mfa`?: boolean;
        `signingKey`?: boolean;
        `certificates`?: boolean;
        `appPasswords`?: boolean;
        `kerberos`?: boolean;
        `delegate`?: boolean;
        `selfIssued`?: boolean;
        `wallet`?: boolean;
        `devices`?: boolean;
        `ciba`?: boolean;
        `accessRequests`?: boolean;
        `accessRequest`?: boolean;
        `agents`?: boolean;
        `agentApprovals`?: boolean;
        `agentNotifications`?: boolean;
        `agentHosts`?: boolean;
        `agentDelegations`?: boolean;
        `agentSponsorships`?: boolean;
        `agentSupervision`?: boolean;
        `device`?: boolean;
        `claimSources`?: boolean;
        `connectedAccounts`?: boolean
      };
      `tabs`?: {
        `hardware`?: boolean;
        `oath`?: boolean;
        `yubiotp`?: boolean;
        `piv`?: boolean;
        `ssh`?: boolean;
        `openpgp`?: boolean;
        `agentHosts`?: boolean;
        `agentSponsorships`?: boolean
      };
      `cards`?: {
        `deviceBound`?: boolean;
        `risc`?: boolean;
        `caep`?: boolean;
        `alfa`?: boolean;
        `acme`?: boolean;
        `est`?: boolean;
        `scep`?: boolean;
        `ciba`?: boolean;
        `gnap`?: boolean;
        `rememberBrowser`?: boolean;
        `photoUpload`?: boolean;
        `passkeyEnrol`?: boolean;
        `totpEnrol`?: boolean;
        `recoveryEnrol`?: boolean;
        `hotp`?: boolean;
        `yubiotpEnrol`?: boolean;
        `emailFactor`?: boolean;
        `appPasswordCreate`?: boolean;
        `signingKeyGenerate`?: boolean;
        `smime`?: boolean;
        `openpgpEnrol`?: boolean;
        `pivEnrol`?: boolean
      };
      `waiting`?: {
        `agentApprovals`?: integer;
        `agentSponsorships`?: integer;
        `agentSupervision`?: integer
      }
    }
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

model AccountAnnouncements {
  `now`: numeric;
  `everyMs`: numeric;
  `announcements`: (WithIdAtMessage)[];
  @js(#{`description`:"What waits for you (`waiting`), and what was answered since your tab first asked (`settled`). `path` is the page, below the portal."})
  `attention`: {
    `id`: string;
    `at`: string;
    `kind`: string;
    `state`: "waiting" | "settled";
    `path`: string;
  }[];
}

@endpoint("/account-api/announcements",
  "get",
  #{
    `operationId`:"getAnnouncements",
    `tags`:#["API"],
    `summary`:"Announcements for everybody signed in to the portal",
    `description`:"What an administrator broadcast to the user portal after `since` — the `now` this operation answered your tab's first ask with — within `ssf.announcementKeepS`, oldest first. With no `since` it answers only `now`, so a tab shows what arrived after it signed in. `everyMs` is how often to ask again. `attention` is what waits for you: a request to answer, or a notice to read, with the portal page it is on.",
    `parameters`:#[
      #{
        `name`:"since",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `example`:"0"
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person"
  })
op `getAnnouncements`(@js(#{`pattern`:"^[0-9]{1,16}$"}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: AccountAnnouncements,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@endpoint("/account-api/locale",
  "get",
  #{
    `operationId`:"getLocale",
    `tags`:#["API"],
    `summary`:"The language data a page for nobody is drawn with",
    `description`:"For the pages a person reaches with no sign-in — an activation or reset link, the forgot-password form, an address verification: the negotiation from the browser alone, the portal's catalogs, the offered locales and the build.",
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
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"public"
  })
op `getLocale`(`responses/200/content/application~1json/schema`: {
    `locale`?: WithNegotiatedDescriptionCatalogsEtc4;
    `version`?: WithVersionBuildInfo
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@js(#{
    `additionalProperties`:false,
    `properties`:#{`dn`:#{`type`:"string"}},
    `$types`:#["object","null"]
  }) @hoisted model get_account_api_overview_r200_application_json_entry_h5 {}

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `classes`:#{
        `type`:"array",
        `items`:#{
          `type`:"object",
          `additionalProperties`:false,
          `properties`:#{
            `id`:#{`type`:"string"},
            `name`:#{`type`:"string"},
            `rfc`:#{`type`:"string"},
            `oid`:#{`type`:"string"},
            `what`:#{`type`:"string"},
            `rows`:#{
              `type`:"array",
              `items`:#{
                `type`:"object",
                `additionalProperties`:false,
                `properties`:#{
                  `ldap`:#{`type`:"string"},
                  `label`:#{`type`:"string"},
                  `rfc`:#{`type`:"string"},
                  `note`:#{`type`:"string"},
                  `must`:#{`type`:"boolean"},
                  `secret`:#{`type`:"boolean"},
                  `binary`:#{`type`:"boolean"},
                  `present`:#{`type`:"boolean"},
                  `count`:#{`type`:"integer"},
                  `values`:#{`type`:"array",`items`:#{`type`:"string"}},
                  `bytes`:#{`type`:"integer"},
                  `editable`:#{`type`:"boolean"},
                  `multi`:#{`type`:"boolean"},
                  `seen`:#{`type`:"string"}
                }
              }
            },
            `held`:#{`type`:"integer"},
            `total`:#{`type`:"integer"}
          }
        }
      },
      `held`:#{`type`:"integer"},
      `total`:#{`type`:"integer"}
    },
    `$types`:#["object","null"]
  }) @hoisted model get_account_api_overview_r200_application_json_directory_h7 {}

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `path`:#{`type`:"string"},
      `origin`:#{`type`:"string"},
      `selfService`:#{`type`:"boolean"},
      `limits`:#{
        `type`:"object",
        `additionalProperties`:false,
        `properties`:#{
          `maxFileBytes`:#{`type`:"number"},
          `maxStoredBytes`:#{`type`:"number"},
          `minPixels`:#{`type`:"number"},
          `maxPixels`:#{`type`:"number"},
          `types`:#{`type`:"array",`items`:#{`type`:"string"}}
        }
      }
    },
    `$types`:#["object","null"]
  }) @hoisted model get_account_api_overview_r200_application_json_photo_h8 {}

@endpoint("/account-api/overview",
  "get",
  #{
    `operationId`:"getOverview",
    `tags`:#["Overview"],
    `summary`:"Who you are, this session, and how you sign in",
    `description`:"Your username, subject and directory entry's DN; when the sign-on session began, how it authenticated (amr, acr) and when it ends; every standard inetOrgPerson attribute your entry holds, from a fixed list (`directory`, null with no directory or no entry — then `session` carries what the sign-in said). A row you may change carries `editable`, `multi` and `seen` (a token of the values shown, which a change sends back), and only while portalPages.overview.updateCore or updateExtended allows that attribute; both are off by default, and uid, dn, cn and what an access policy or a verification relies on are never among them. A summary of your credentials (`mechanisms`); the language your entry holds with those offered (`language`); and the realm's custom attributes whose definition shows them on the portal, with your values and whether you may change them (`customAttributes`, empty with no entry).\n\nThe door of the portal's `GET /portal`.",
    `parameters`:#[
      #{
        `name`:"done",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `example`:"example"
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal"
  })
op `getOverview`(@js(#{`maxLength`:200}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: {
    `username`?: string;
    `sub`?: string;
    `entry`?: get_account_api_overview_r200_application_json_entry_h5;
    `session`?: {`email`?: string; `name`?: string};
    `signOn`?: {
      `startedAt`?: numeric;
      `authTime`?: numeric;
      `authentications`?: numeric;
      `amr`?: (string)[];
      `acr`?: string;
      `deviceBound`?: {
        `bound`?: boolean;
        `alg`?: string;
        `fact`?: string;
        `reasons`?: (string)[]
      }
    };
    `sessionEnds`?: numeric;
    `timesSignedIn`?: NullableNumber;
    `directory`?: get_account_api_overview_r200_application_json_directory_h7;
    `mechanisms`?: {
      `password`?: boolean;
      `keys`?: integer;
      `totp`?: boolean;
      `totpUsable`?: boolean;
      `mfaRequired`?: boolean;
      `secondFactor`?: string;
      `backupCodes`?: {
        `present`?: boolean;
        `usable`?: boolean;
        `remaining`?: numeric;
        `total`?: numeric
      }
    };
    `language`?: {`held`?: string; `offered`?: (WithTagName)[]};
    `customAttributes`?: ({
      `name`?: string;
      `label`?: string;
      `description`?: string;
      `syntax`?: string;
      `multi`?: boolean;
      `values`?: (string)[];
      `editable`?: boolean
    })[];
    `photo`?: get_account_api_overview_r200_application_json_photo_h8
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/language",
  "post",
  #{
    `operationId`:"setLanguage",
    `tags`:#["Overview"],
    `summary`:"Sets or removes your preferred language",
    `description`:"Writes `preferredLanguage` on your own entry (RFC 2798), which ranks above the browser for every page this service draws for you, and sets the language cookie; an empty `lang` removes it and follows the browser. A tag no catalog answers is refused.\n\nThe door of the portal's `POST /portal/language`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/language",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`lang`:""}}}}
  })
op `setLanguage`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"A BCP 47 tag this service has a catalog for, or empty to follow the browser.",
      `maxLength`:64
    }) `lang`?: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/photo",
  "post",
  #{
    `operationId`:"setProfilePhoto",
    `tags`:#["Overview"],
    `summary`:"Sets your profile photo",
    `description`:"Keeps `image`, a base64-encoded JPEG or PNG, as your photo: its metadata is removed, it gets a new random address, and the `picture` claim names that address from now on. The file's bytes decide its type, and the realm's limits are on the Overview's `photo.limits`.\n\nThe door of the portal's `POST /portal/photo`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"Product mode, with no public base URL pinned.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `413`:#{
        `description`:"The file is larger than the realm keeps.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/photo",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`image`:"not-an-image"}}}}
  })
op `setProfilePhoto`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `maxLength`:4194304,
      `description`:"The JPEG or PNG file, base64-encoded."
    }) `image`: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGoEtc4,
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
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/413/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/photo/remove",
  "post",
  #{
    `operationId`:"removeProfilePhoto",
    `tags`:#["Overview"],
    `summary`:"Removes your profile photo",
    `description`:"Removes the image and the `picture` claim's address. A copy from a federation partner stays removed: the next sign-in through them does not bring it back.\n\nThe door of the portal's `POST /portal/photo/remove`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/photo/remove"
  })
op `removeProfilePhoto`(`responses/200/content/application~1json/schema`: WithOkMessageGoEtc4,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@js(#{`maxItems`:100}) @hoisted model post_account_api_attributes_b_application_json_values_v1_h11 is (StringMax1024)[];
  

@js(#{
    `description`:"Every value the attribute is to hold afterwards; none clears it. A single-valued attribute takes one."
  }) @hoisted union post_account_api_attributes_b_application_json_values_h12 {
    EmptyText,
    post_account_api_attributes_b_application_json_values_v1_h11
  }

@endpoint("/account-api/attributes",
  "post",
  #{
    `operationId`:"setCustomAttribute",
    `tags`:#["Overview"],
    `summary`:"Replaces your own values of one custom attribute",
    `description`:"Writes `values` as every value the realm's custom attribute `attribute` holds on your own entry, checked against its syntax; no values clears it. Only an attribute whose definition shows it on the portal and lets you edit it (`customAttributes[].editable` on the Overview). A value the realm's attribute policy requires may not be emptied in product mode.\n\nThe door of the portal's `POST /portal/attributes`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/attributes",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`attribute`:"no-such-attribute",`values`:#[]}}}}
  })
op `setCustomAttribute`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `maxLength`:64,
      `description`:"The custom attribute's name, one this realm's definition lets you edit on the portal."
    }) `attribute`: string;
    `values`?: post_account_api_attributes_b_application_json_values_h12
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/directory-attribute",
  "post",
  #{
    `operationId`:"setDirectoryAttribute",
    `tags`:#["Overview"],
    `summary`:"Replaces your own values of one directory attribute Overview shows",
    `description`:"Writes `values` as every value the directory attribute `attribute` holds on your own entry. The attribute is one Overview shows and offers as editable: a required attribute of the account while portalPages.overview.updateCore is on, or another attribute that page shows while portalPages.overview.updateExtended is on. Both are off by default. uid, dn and cn are never accepted, nor a password, a binary value or mail, nor an attribute an access policy, identity assurance or the attribute policy relies on (employeeType, departmentNumber, ou, o, employeeNumber, title, manager and the birth details among them). The values are replaced in one write. `seen`, optional, is the row's `seen` from the Overview: when it is sent the write happens only while the attribute still holds what the page showed, and otherwise the answer is 409 and nothing is written; without it the last write wins, as in 1.1. The portal always sends it. No values clears it. A value the realm's attribute policy requires may not be emptied in product mode.\n\nThe door of the portal's `POST /portal/directory-attribute`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The attribute changed after the Overview showed it, so nothing was written; draw the page again.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/directory-attribute",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`attribute`:"telephoneNumber",`values`:#["+44 20 7946 0000"],`seen`:"T1zm1yWx2a8vYb6dB7m9p0Xc3kHq9Lw2nR5sJ4tU6vE"}}}}
  })
op `setDirectoryAttribute`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `maxLength`:64,
      `description`:"The directory attribute's name, one Overview shows and the matching switch allows."
    }) `attribute`: string;
    `values`?: post_account_api_attributes_b_application_json_values_h12;
    @js(#{
      `maxLength`:64,
      `description`:"Optional. The `seen` the Overview carried on this attribute's row: a token of the values it showed. Sent, a write is made only while the attribute still holds those values (409 otherwise); left out, the last write wins."
    }) `seen`?: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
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
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;


@endpoint("/account-api/applications",
  "get",
  #{
    `operationId`:"getApplications",
    `tags`:#["Applications"],
    `summary`:"The applications you can be signed in to",
    `description`:"Every registered application that is a sign-in destination (OpenID Connect, OAuth 2.0, SAML 2.0, SAML 1.1, WS-Federation) for which the issuance policy, asked as a dry run, permits you at least one family — its home page, the identity-provider-initiated sign-in links it offers (`launches`, each /launch/{app}?protocol=…), the families permitted and withheld. Twenty to a page; the counts of those refused and not evaluated are carried too.\n\nThe door of the portal's `GET /portal/applications`.",
    `parameters`:#[
      #{
        `name`:"done",
        `in`:"query",
        `required`:false,
        `schema`:null
      },
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page of the list, 1 for the first.",
        `example`:1
      },
      #{
        `name`:"reauthenticate",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"`1`: each launch link asks for a fresh sign-in (#1072) — `forceAuthn=true` for SAML, `wfresh=0` for WS-Federation, `prompt=login` passed to an OpenID Connect client — so the person may choose dynamic roles for that application. The portal's *Sign in again*."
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/applications"
  })
op `getApplications`(@js(#{`maxLength`:200}) `parameters/0/schema`: string,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/1/schema`: unknown,
  `parameters/2/schema`: "1" | "",
  `responses/200/content/application~1json/schema`: {
    `rows`?: ({
      `identifier`?: string;
      `name`?: string;
      `homePage`?: NullableString;
      `launchable`?: (string)[];
      `description`?: string;
      `families`?: (string)[];
      `ways`?: (string)[];
      `withheld`?: (string)[];
      `launches`?: ({`protocol`?: string; `label`?: string; `url`?: string})[]
    })[];
    `page`?: integer;
    `pages`?: integer;
    `refused`?: integer;
    `notSignIn`?: integer;
    `scanned`?: integer;
    `total`?: integer;
    `truncated`?: boolean;
    `limit`?: numeric;
    `reauthenticate`?: boolean;
    `rolesOffered`?: boolean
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@js(#{
    `additionalProperties`:false,
    `properties`:#{
      `applies`:#{`type`:"boolean"},
      `why`:#{`type`:"string"},
      `state`:#{`type`:"string"},
      `since`:#{`type`:"string"},
      `hours`:#{`type`:"number"},
      `moves`:#{`type`:"array",`items`:#{`type`:"string"}}
    },
    `$types`:#["object","null"]
  }) @hoisted model get_account_api_signals_r200_application_json_participation_h21 {}

@endpoint("/account-api/signals",
  "get",
  #{
    `operationId`:"getSecurityActivity",
    `tags`:#["Security activity"],
    `summary`:"The security events this portal was told about you",
    `description`:"The CAEP and RISC events this portal received as a Shared Signals receiver that are about you (an event it cannot tie to you is left out), twenty to a page, each with whether its signature verified and what this portal did with it; and whether events about your account are shared (RISC section 2.8, `participation`, null while RISC is off).\n\nThe door of the portal's `GET /portal/signals`.",
    `parameters`:#[
      #{
        `name`:"done",
        `in`:"query",
        `required`:false,
        `schema`:null
      },
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The page of the list, 1 for the first.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/signals"
  })
op `getSecurityActivity`(@js(#{`maxLength`:200}) `parameters/0/schema`: string,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/1/schema`: unknown,
  `responses/200/content/application~1json/schema`: {
    `incomplete`?: boolean;
    `rows`?: ({
      `at`?: Shape;
      `name`?: string;
      `vocabulary`?: string;
      `type`?: string;
      @js(#{
        `x-free-form`:"The event's payload as a transmitter signed it: CAEP and RISC events carry members by event type, and an unknown type is shown as it came.",
        `description`:"The event's payload as a transmitter signed it: CAEP and RISC events carry members by event type, and an unknown type is shown as it came."
      }) `payload`?: unknown;
      `verified`?: boolean;
      `verificationNote`?: string;
      `reactions`?: ({
        `failed`?: boolean;
        `skipped`?: string;
        `observed`?: boolean;
        `ended`?: numeric
      })[]
    })[];
    `page`?: integer;
    `pages`?: integer;
    `participation`?: get_account_api_signals_r200_application_json_participation_h21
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/signals",
  "post",
  #{
    `operationId`:"moveRiscParticipation",
    `tags`:#["Security activity"],
    `summary`:"Stops, cancels stopping, or resumes sharing security events about you",
    `description`:"RISC 1.0 section 2.8's account-holder moves. Opting out takes effect only after risc.optOutDelayHours, and can be cancelled until then.\n\nThe door of the portal's `POST /portal/signals`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"That move is not one your account can make now.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"Shared Signals is off, so nothing was recorded.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/signals",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`move`:"optOutCancelled"}}}}
  })
op `moveRiscParticipation`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"The move: start opting out, cancel that, or opt back in."
    }) `move`?: "optOutInitiated" | "optOutCancelled" | "optIn"
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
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
  }) `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/sign-ins",
  "get",
  #{
    `operationId`:"getSignIns",
    `tags`:#["Recent sign-ins"],
    `summary`:"Your assessed sign-ins, with the application of each",
    `description`:"One page (`paging`, moved by `page`, newest first) of the assessments of your sign-ins: when, the city, country and network, the browser and system, the door, the application (the client the sign-in named), the risk level, and your answer if you gave one. `days` is how far back the list looks (`audit.authenticationHistoryDays`, thirty by default, set per realm). `paging.total` counts every sign-in of that window. `thisSession` is the assessment of the session this token was issued on.\n\nThe door of the portal's `GET /portal/sign-ins`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `rows`, newest first. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/sign-ins"
  })
op `getSignIns`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithDaysThisSessionPagingEtc4,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/sign-ins",
  "post",
  #{
    `operationId`:"answerSignIn",
    `tags`:#["Recent sign-ins"],
    `summary`:"Says whether a sign-in was you",
    `description`:"`confirm` is recorded, and lowers your standing only when said from another, low-risk session. `deny` puts your standing at HIGH: everything you hold is ended, this session included, and RISC is told the credential is compromised (`ended: true`).\n\nThe door of the portal's `POST /portal/sign-ins`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/sign-ins",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"deny",`assessment`:"no-such-id"}}}}
  })
op `answerSignIn`(`requestBody/content/application~1json/schema`: {
    @js(#{`description`:"`confirm`: this was me. `deny`: this was not me."}) `action`: "confirm" | "deny";
    @js(#{
      `minLength`:1,
      `maxLength`:200,
      `description`:"The assessment's id, from the list."
    }) `assessment`: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `ended`?: boolean;
    `view`?: WithDaysThisSessionPagingEtc4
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/consents",
  "get",
  #{
    `operationId`:"getConsents",
    `tags`:#["Consents"],
    `summary`:"What you have agreed each application may ask for",
    `description`:"One page (`paging`) of `groups`, one per application you have consented to, the newest first: its client_id, its name, and each scope with when you agreed (a GeneralizedTime). `administrative` is every scope an application's global consent answered for you that still stands, which is not yours to withdraw.\n\nThe door of the portal's `GET /portal/consents`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/consents"
  })
op `getConsents`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithPagingGroupsAdministrative,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/consents",
  "post",
  #{
    `operationId`:"withdrawConsent",
    `tags`:#["Consents"],
    `summary`:"Withdraws a consent of yours",
    `description`:"One scope (`action=scope`) or everything an application holds (`action=application`). Every token that application holds for you under it is revoked, and a refresh token granted before is refused even after you agree again. A consent that is not on your own entry is refused.\n\nThe door of the portal's `POST /portal/consents`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/consents",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"scope",`client`:"no-such-id",`scope`:"no-such-id"}}}}
  })
op `withdrawConsent`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"`scope`: withdraw one scope. `application`: withdraw everything one application holds."
    }) `action`: "scope" | "application";
    @js(#{
      `minLength`:1,
      `maxLength`:512,
      `description`:"The application's client_id."
    }) `client`: string;
    @js(#{`description`:"The scope, for `action=scope`.",`maxLength`:1024}) `scope`?: string;
    `page`?: EmptyTextOrIntegerFrom1To1000003
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithPagingGroupsAdministrative
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/gnap",
  "get",
  #{
    `operationId`:"getGnapGrants",
    `tags`:#["GNAP grants"],
    `summary`:"The GNAP grants you gave",
    `description`:"One page (`paging`) of `rows`: each grant whose resource owner you are — the client, its state or why it ended, its access rights (RFC 9635 objects or references), the tokens issued under it, when it was granted and until when, and whether you may revoke it. The same view an administrator's user page draws. Under cells, `cells` says when another cell may hold more.\n\nThe door of the portal's `GET /portal/gnap`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/gnap"
  })
op `getGnapGrants`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithUserTotalRowsEtc5,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/gnap",
  "post",
  #{
    `operationId`:"revokeGnapGrant",
    `tags`:#["GNAP grants"],
    `summary`:"Revokes a GNAP grant you gave",
    `description`:"The client's own RFC 9635 section 5.4 act, performed for you: every token issued under the grant stops working, the grant is finalized as revoked, and CAEP session-revoked is sent. A grant that is not yours is refused.\n\nThe door of the portal's `POST /portal/gnap`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/gnap",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`grant`:"no-such-id"}}}}
  })
op `revokeGnapGrant`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `minLength`:1,
      `maxLength`:4096,
      `pattern`:"^[A-Za-z0-9_-]+$",
      `description`:"The grant to end, from the list."
    }) `grant`: string;
    `page`?: EmptyTextOrIntegerFrom1To1000003
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithUserTotalRowsEtc5
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/email",
  "get",
  #{
    `operationId`:"getEmail",
    `tags`:#["Email"],
    `summary`:"Your email address, its messages, and what was sent",
    `description`:"`address` and whether it is `verified`, a change waiting for its link (`changing`), whether mail can be sent (`available`), the message `categories` (only `notification` is `optional`; `sent` says whether you are sent it), and one page of the messages `sent` to you, newest first — never their bodies — moved by `sentPage` and described by `sentPaging`.\n\nThe door of the portal's `GET /portal/email`.",
    `parameters`:#[
      #{
        `name`:"sentPage",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `sent`, newest first. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/email"
  })
op `getEmail`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: {
    `address`?: string;
    `verified`?: boolean;
    `changing`?: string;
    `available`?: boolean;
    `categories`?: (WithIdLabelWhatEtc5)[];
    `sent`?: ({
      `queuedAt`?: Shape;
      `subject`?: NullableString;
      `to`?: NullOrStringOrString;
      `state`?: NullableString
    })[];
    `sentPaging`?: WithPagePagesPerEtc4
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{
    `description`:"`verify` sends a link to the address on your entry; `change` sends one to `address`; `preferences` saves `notification`."
  }) @hoisted union post_account_api_email_b_application_json_action_h86 {
    EmptyText,
    "verify" | "preferences" | "change"
  }

  

@js(#{`description`:"`on` to be sent notifications, for `preferences`."}) @hoisted union post_account_api_email_b_application_json_notification_h88 {
    EmptyText,
    "0" | "1" | "true" | "false" | "on" | "off" | "yes" | "no"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/email",
  "post",
  #{
    `operationId`:"postEmail",
    `tags`:#["Email"],
    `summary`:"Verifies your address, changes it, or saves your choices",
    `description`:"`verify` sends a verification link to your address; `change` sends one to a new address, which takes effect only when that link is used; `preferences` saves whether you are sent notifications. The two that send mail are rate limited. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/email`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; try again later.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/email",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"change",`address`:"not-an-address"}}}}
  })
op `postEmail`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_email_b_application_json_action_h86;
    @js(#{`description`:"The new address, for `change`.",`maxLength`:254}) `address`?: string;
    `notification`?: post_account_api_email_b_application_json_notification_h88
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc4,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc48,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc48,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/verify-email",
  "get",
  #{
    `operationId`:"getEmailVerification",
    `tags`:#["Email"],
    `summary`:"Checks an address verification link, and spends nothing",
    `description`:"Takes no token: the link's `user` and `token` are the credential. Answers the address the link would verify, or `view.refused`. Opening it spends nothing, so a mail scanner cannot verify an address nobody read. Rate limited.\n\nThe door of the portal's `GET /portal/verify-email`.",
    `parameters`:#[
      #{
        `name`:"user",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The username the link names.",
        `example`:"nobody-example"
      },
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
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; `view.refused` says so.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"link",
    `x-mirrors`:"GET /portal/verify-email"
  })
op `getEmailVerification`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:256}]}}) `parameters/0/schema`: unknown,
  `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: WithAddressUsernameToken,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

  

  

@endpoint("/account-api/verify-email",
  "post",
  #{
    `operationId`:"verifyEmail",
    `tags`:#["Email"],
    `summary`:"Verifies the address an address verification link names",
    `description`:"Spends the link. Answers `view.verified`, or `view.refused`. Rate limited.\n\nThe door of the portal's `POST /portal/verify-email`.",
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
      `429`:#{
        `description`:"Too many attempts; `view.refused` says so.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"link",
    `x-mirrors`:"POST /portal/verify-email",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`user`:"nobody-example",`token`:"no-such-token"}}}}
  })
op `verifyEmail`(`requestBody/content/application~1json/schema`: WithUserToken,
  `responses/200/content/application~1json/schema`: WithOkMessageGoEtc42,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/forgot-password",
  "get",
  #{
    `operationId`:"getForgotPassword",
    `tags`:#["Forgotten password"],
    `summary`:"Whether a forgotten password can be reset here, and how",
    `description`:"`threeFields` when a recovery code is asked for beside the account and its address. 404 where self-service reset is not offered (the setting off, no transport, or development mode).\n\nThe door of the portal's `GET /portal/forgot-password`.",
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
      `404`:#{
        `description`:"Not offered here; `view.notOffered` says so.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"public",
    `x-mirrors`:"GET /portal/forgot-password"
  })
op `getForgotPassword`(`responses/200/content/application~1json/schema`: WithThreeFieldsNoteTooManyEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc44,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/forgot-password",
  "post",
  #{
    `operationId`:"requestPasswordReset",
    `tags`:#["Forgotten password"],
    `summary`:"Asks for a password reset link",
    `description`:"Answers ONE SENTENCE whatever happened (`view.note`), before the work is done, so neither its words nor its timing say whether the account exists; the link, if any, is mailed to the address on the account. Rate limited per account and address.\n\nThe door of the portal's `POST /portal/forgot-password`.",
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
      `404`:#{
        `description`:"Not offered here.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; `view.tooMany` says so.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"public",
    `x-mirrors`:"POST /portal/forgot-password",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`account`:"nobody-example"}}}}
  })
op `requestPasswordReset`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"Your username, or the address on your account.",
      `maxLength`:256
    }) `account`?: string;
    @js(#{
      `description`:"The address on your account, where a recovery code is asked for.",
      `maxLength`:254
    }) `address`?: string;
    @js(#{
      `description`:"One of your recovery codes, where one is asked for.",
      `maxLength`:64
    }) `code`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithThreeFieldsNoteTooManyEtc4
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc44,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc44,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/pseudonyms",
  "get",
  #{
    `operationId`:"getPseudonyms",
    `tags`:#["Sign-in names"],
    `summary`:"The other names you can sign in with",
    `description`:"`pseudonyms` are live. `pending` is an email that is not a name until its link is opened. `cap` is eight. `available` says whether an email can be mailed a link.\n\nThe door of the portal's `GET /portal/pseudonyms`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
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
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/pseudonyms"
  })
op `getPseudonyms`(`responses/200/content/application~1json/schema`: {
    `pseudonyms`?: (string)[];
    `pending`?: NullableString;
    `cap`?: numeric;
    `available`?: boolean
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
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{
    `description`:"`add` adds `value`; `remove` drops it; `cancel-pending` drops a name that is waiting for its link."
  }) @hoisted union post_account_api_pseudonyms_b_application_json_action_h110 {
    EmptyText,
    "add" | "remove" | "cancel-pending"
  }

@endpoint("/account-api/pseudonyms",
  "post",
  #{
    `operationId`:"postPseudonyms",
    `tags`:#["Sign-in names"],
    `summary`:"Adds, removes or cancels one sign-in name",
    `description`:"`add` of an email mails a link to `/portal/verify-pseudonym` and is not a name until that link is used, unless the address is already your verified one. Any other name is live at once. `remove` drops a live name. `cancel-pending` drops a name waiting for its link. Adding is rate limited. The link's secret is not in the answer.\n\nThe door of the portal's `POST /portal/pseudonyms`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; try again later.",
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
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/pseudonyms",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"remove",`value`:"nobody-example"}}}}
  })
op `postPseudonyms`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_pseudonyms_b_application_json_action_h110;
    @js(#{`description`:"The name, for `add` and `remove`.",`maxLength`:254}) `value`?: string
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc4,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc43,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc43,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc43,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/verify-pseudonym",
  "get",
  #{
    `operationId`:"getPseudonymVerification",
    `tags`:#["Sign-in names"],
    `summary`:"Checks a sign-in-name link, and spends nothing",
    `description`:"Takes no token: the link's `user` and `token` are the credential. Answers the name the link would confirm. Opening it spends nothing. This is not `/portal/verify-email`. Rate limited.\n\nThe door of the portal's `GET /portal/verify-pseudonym`.",
    `parameters`:#[
      #{
        `name`:"user",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The username the link names.",
        `example`:"nobody-example"
      },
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
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; `view.refused` says so.",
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
    `x-access`:"link",
    `x-mirrors`:"GET /portal/verify-pseudonym"
  })
op `getPseudonymVerification`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:256}]}}) `parameters/0/schema`: unknown,
  `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: WithAddressUsernameToken,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

  

  

@endpoint("/account-api/verify-pseudonym",
  "post",
  #{
    `operationId`:"verifyPseudonym",
    `tags`:#["Sign-in names"],
    `summary`:"Confirms the sign-in name a link names",
    `description`:"Spends the link. Answers `view.verified`, or `view.refused`. Rate limited. Not the recovery-address link.\n\nThe door of the portal's `POST /portal/verify-pseudonym`.",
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
      `429`:#{
        `description`:"Too many attempts; `view.refused` says so.",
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
    `x-access`:"link",
    `x-mirrors`:"POST /portal/verify-pseudonym",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`user`:"nobody-example",`token`:"no-such-token"}}}}
  })
op `verifyPseudonym`(`requestBody/content/application~1json/schema`: WithUserToken,
  `responses/200/content/application~1json/schema`: WithOkMessageGoEtc42,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/localized-claims",
  "get",
  #{
    `operationId`:"getLocalizedClaims",
    `tags`:#["Claim languages"],
    `summary`:"The names and addresses stored in another language",
    `description`:"The signed-in person's `stsLocalizedClaims` (#1328): a language of name, given_name, family_name, middle_name, nickname, address, profile and website. `offered` is the languages this realm publishes. The person is the access token's subject.\n\nThe door of the portal's `GET /portal/claim-languages`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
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
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/claim-languages"
  })
op `getLocalizedClaims`(`responses/200/content/application~1json/schema`: {
    `claims`?: LocalizedClaimsDocument;
    `offered`?: (string)[]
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
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc5,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/localized-claims",
  "post",
  #{
    `operationId`:"postLocalizedClaims",
    `tags`:#["Claim languages"],
    `summary`:"Stores or removes one language of your name, address, profile or website",
    `description`:"One cell of the signed-in person's language document (#1328). `claim` is one of name, given_name, family_name, middle_name, nickname, address, profile or website. For address, the six address fields are the value and `value` is ignored. An empty value, or `remove`, deletes that language. A tag that is not well-formed is refused and nothing is written. The person is the access token's subject.\n\nThe door of the portal's `POST /portal/claim-languages`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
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
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/claim-languages",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`claim`:"name",`locale`:"fr",`value`:"Alice"}}}}
  })
op `postLocalizedClaims`(`requestBody/content/application~1json/schema`: {
    @js(#{`maxLength`:64,`description`:"name, given_name, family_name, middle_name, nickname, address, profile or website."}) `claim`?: string;
    @js(#{`maxLength`:64,`description`:"A BCP 47 language tag."}) `locale`?: string;
    @js(#{`maxLength`:8000,`description`:"The value, for a claim other than address. Empty removes that language."}) `value`?: string;
    @js(#{`maxLength`:8000,`description`:"The formatted address, when `claim` is address."}) `formatted`?: string;
    @js(#{`maxLength`:8000}) `street_address`?: string;
    @js(#{`maxLength`:8000}) `locality`?: string;
    @js(#{`maxLength`:8000}) `region`?: string;
    @js(#{`maxLength`:8000}) `postal_code`?: string;
    @js(#{`maxLength`:8000}) `country`?: string;
    `remove`?: LocalizedClaimsRemove
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc43,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc43,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/owned/roles",
  "get",
  #{
    `operationId`:"getOwnedRoles",
    `tags`:#["Resources I own"],
    `summary`:"What you own: roles",
    `description`:"One page (`paging`, moved by `page`) of the roles whose `owner` values name you or a group you are in (#604), in name order. Each row's `via` says how it is yours: `you` where an owner value is your own entry, and `groups`, the groups of yours it names. Since #607 an owner may administer what they own through /admin-api with owner:read and owner:write.\n\nThe door of the portal's `GET /portal/owned/roles`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `rows`. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/owned/roles"
  })
op `getOwnedRoles`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithKindPagingRows,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/owned/groups",
  "get",
  #{
    `operationId`:"getOwnedGroups",
    `tags`:#["Resources I own"],
    `summary`:"What you own: groups",
    `description`:"One page (`paging`, moved by `page`) of the groups whose `owner` values name you or a group you are in (#604), in name order. Each row's `via` says how it is yours: `you` where an owner value is your own entry, and `groups`, the groups of yours it names. Since #607 an owner may administer what they own through /admin-api with owner:read and owner:write.\n\nThe door of the portal's `GET /portal/owned/groups`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `rows`. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/owned/groups"
  })
op `getOwnedGroups`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithKindPagingRows,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/owned/service-accounts",
  "get",
  #{
    `operationId`:"getOwnedServiceAccounts",
    `tags`:#["Resources I own"],
    `summary`:"What you own: service accounts",
    `description`:"One page (`paging`, moved by `page`) of the service accounts whose `stsServiceAccountOwner` values name you or a group you are in (#604), in name order. Each row's `via` says how it is yours: `you` where an owner value is your own entry, and `groups`, the groups of yours it names. Since #607 an owner may administer what they own through /admin-api with owner:read and owner:write.\n\nThe door of the portal's `GET /portal/owned/service-accounts`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `rows`. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/owned/service-accounts"
  })
op `getOwnedServiceAccounts`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithKindPagingRows,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/owned/applications",
  "get",
  #{
    `operationId`:"getOwnedApplications",
    `tags`:#["Resources I own"],
    `summary`:"What you own: applications",
    `description`:"One page (`paging`, moved by `page`) of the applications whose `appOwner` values name you or a group you are in (#604), in name order. Each row's `via` says how it is yours: `you` where an owner value is your own entry, and `groups`, the groups of yours it names. Since #607 an owner may administer what they own through /admin-api with owner:read and owner:write.\n\nThe door of the portal's `GET /portal/owned/applications`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `rows`. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/owned/applications"
  })
op `getOwnedApplications`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithKindPagingRows,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/shared",
  "get",
  #{
    `operationId`:"getShared",
    `tags`:#["Sharing"],
    `summary`:"What you share through User-Managed Access",
    `description`:"One page (`paging`) of `resources`: the resources resource servers registered on your behalf, each with its scopes and the `shares` your sharing policy holds for it; the `custom` rules of your policy the share form did not write, with their ALFA; the `pending` requests waiting for your approval; and, where the realm allows it (`alfaEditing`), your whole policy as `alfa`. `enabled` says whether UMA is on.\n\nThe door of the portal's `GET /portal/shared`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/shared"
  })
op `getShared`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithOkEnabledResourcesEtc10,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@js(#{
    `description`:"approve, refuse: the waiting request's id, from the list."
  }) @hoisted union post_account_api_shared_b_application_json_pending_h149 {
    EmptyText,
    StringMin1Max256Matching8fe5b0
  }

  

  

@js(#{`description`:"share: the resource's _id, one of yours."}) @hoisted union post_account_api_shared_b_application_json_resource_h152 {
    EmptyText,
    StringMin1Max256Matching8fe5b0
  }

  

  

  

@hoisted union post_account_api_shared_b_application_json_scope_v1_h156 {
    StringMin1Max256,
    (StringMin1Max256)[]
  }

@js(#{
    `description`:"share: the scopes, each one the resource was registered with."
  }) @hoisted union post_account_api_shared_b_application_json_scope_h157 {
    EmptyText,
    post_account_api_shared_b_application_json_scope_v1_h156
  }

  

@js(#{`description`:"share: who the share is with."}) @hoisted union post_account_api_shared_b_application_json_recipientKind_h159 {
    EmptyText,
    "person" | "group" | "realm" | "claim"
  }

  

  

@js(#{
    `description`:"share: the username, the group's name, or the claim's value."
  }) @hoisted union post_account_api_shared_b_application_json_recipient_h162 {
    EmptyText,
    StringMin1Max256
  }

  

  

@js(#{`description`:"share, recipientKind claim: the claim's name."}) @hoisted union post_account_api_shared_b_application_json_claim_h165 {
    EmptyText,
    StringMin1Max256
  }

  

  

@js(#{`description`:"share: an optional date the share ends."}) @hoisted union post_account_api_shared_b_application_json_expires_h168 {
    EmptyText,
    StringMin1Max256
  }

  

  

@js(#{
    `description`:"share: an optional authentication level the requesting party's session must meet."
  }) @hoisted union post_account_api_shared_b_application_json_acr_h171 {
    EmptyText,
    StringMin1Max256
  }

  

@js(#{`description`:"share: ask the owner each time."}) @hoisted union post_account_api_shared_b_application_json_askMe_h173 {
    EmptyText,
    "0" | "1" | "true" | "false" | "on" | "off" | "yes" | "no"
  }

  

  

@js(#{`description`:"unshare: the share's id, from the list."}) @hoisted union post_account_api_shared_b_application_json_share_h176 {
    EmptyText,
    StringMin1Max256Matching8fe5b0
  }

  

@js(#{`maxLength`:65536}) @hoisted scalar post_account_api_shared_b_application_json_alfa_v1_h178 extends string;
  

@js(#{`description`:"alfa: the whole document, as ALFA."}) @hoisted union post_account_api_shared_b_application_json_alfa_h179 {
    EmptyText,
    post_account_api_shared_b_application_json_alfa_v1_h178
  }

  

  

@endpoint("/account-api/shared",
  "post",
  #{
    `operationId`:"actShared",
    `tags`:#["Sharing"],
    `summary`:"Shares a resource, removes a share, or rewrites your policy",
    `description`:"`action` share writes one rule into your sharing policy: a resource of yours, its scopes, and who — a person, a group, anyone signed in to this realm, or anyone whose claim has a value — with an optional expiry, authentication level and \"ask me each time\". `approve` and `refuse` answer a request waiting for you; an approval adds a share for that person for a day. `unshare` removes one and revokes the requesting party tokens that carried it. `alfa` replaces the whole policy, where the realm allows it, and revokes every token over your resources. A resource or share that is not yours is refused.\n\nThe door of the portal's `POST /portal/shared`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/shared",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"unshare",`share`:"no-such-id"}}}}
  })
op `actShared`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"share adds a share; unshare removes one; alfa replaces the whole document, where the realm allows it; approve and refuse answer a request waiting for you."
    }) `action`: "share" | "unshare" | "alfa" | "approve" | "refuse";
    `pending`?: post_account_api_shared_b_application_json_pending_h149;
    `resource`?: post_account_api_shared_b_application_json_resource_h152;
    `scope`?: post_account_api_shared_b_application_json_scope_h157;
    `recipientKind`?: post_account_api_shared_b_application_json_recipientKind_h159;
    `recipient`?: post_account_api_shared_b_application_json_recipient_h162;
    `claim`?: post_account_api_shared_b_application_json_claim_h165;
    `expires`?: post_account_api_shared_b_application_json_expires_h168;
    `acr`?: post_account_api_shared_b_application_json_acr_h171;
    `askMe`?: post_account_api_shared_b_application_json_askMe_h173;
    `share`?: post_account_api_shared_b_application_json_share_h176;
    `alfa`?: post_account_api_shared_b_application_json_alfa_h179;
    `page`?: EmptyTextOrIntegerFrom1To1000003
  },
  `responses/200/content/application~1json/schema`: {
    `stepUp`?: WithAcrValuesPromptMaxAge;
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithOkEnabledResourcesEtc10
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc416,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc416,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc416,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/shared-with-me",
  "get",
  #{
    `operationId`:"getSharedWithMe",
    `tags`:#["Sharing"],
    `summary`:"What others share with you",
    `description`:"One page (`paging`) of `rows`: each permission a requesting party token issued to you carries — the resource, its resource server and owner, the scopes, the client that holds the token, and until when.\n\nThe door of the portal's `GET /portal/shared-with-me`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/shared-with-me"
  })
op `getSharedWithMe`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `paging`?: WithPagePagesTotal;
    `rows`?: ({
      `resourceId`?: string;
      `name`?: string;
      `resourceServer`?: string;
      `owner`?: string;
      `scopes`?: (string)[];
      `client`?: string;
      `expiresAt`?: numeric
    })[]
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/password",
  "get",
  #{
    `operationId`:"getPassword",
    `tags`:#["Password"],
    `summary`:"Whether you have a password, and what one must be",
    `description`:"`hasPassword`, and `rules`: the password policy's rules for you (`enforced` false in development mode, where nothing is checked).\n\nThe door of the portal's `GET /portal/password`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/password"
  })
op `getPassword`(`responses/200/content/application~1json/schema`: WithHasPasswordRules,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/password",
  "post",
  #{
    `operationId`:"changePassword",
    `tags`:#["Password"],
    `summary`:"Changes your password",
    `description`:"Re-proves the current password (rate limited, in the budget the Kerberos keytab shares), screens the new one against breached passwords, applies the password policy, and tells your relying parties over CAEP. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/password`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; try again later.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/password",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`current`:"not-the-password",`next`:"not",`confirm`:"equal"}}}}
  })
op `changePassword`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"Your current password: a change re-proves it.",
      `maxLength`:1024
    }) `current`?: string;
    @js(#{`description`:"The new password.",`maxLength`:1024}) `next`?: string;
    @js(#{`description`:"The new password again.",`maxLength`:1024}) `confirm`?: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc45,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc45,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/keys",
  "get",
  #{
    `operationId`:"getKeys",
    `tags`:#["Passkeys"],
    `summary`:"Your passkeys, and adding one",
    `description`:"Each passkey you hold (`keys`), grouped `device` or `security-key`, with its name, provider, dates, algorithm, what its attestation proved and whether the realm's passkey policy refuses it at sign-in. `enrol` says whether you may add one and, while a registration is waiting, the ceremony to run (`enrol.pending`) and the lanes a passkey may be created in (`enrol.lanes`, #643). `signals` is the WebAuthn Signal API's data, one entry per lane whose user handle you hold.\n\nThe door of the portal's `GET /portal/keys`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/keys"
  })
op `getKeys`(`responses/200/content/application~1json/schema`: WithPasswordMfaRequiredKeysEtc5,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{
    `description`:"`begin` mints a challenge, `finish` answers it, `cancel` drops it."
  }) @hoisted union post_account_api_keys_b_application_json_action_h198 {
    EmptyText,
    "begin" | "finish" | "cancel"
  }

  

@js(#{`description`:"Ignored since #1135: a passkey carries no role."}) @hoisted union post_account_api_keys_b_application_json_role_h200 {
    EmptyText,
    "primary" | "mfa"
  }

  

@js(#{`description`:"`begin`: which call to action was pressed."}) @hoisted union post_account_api_keys_b_application_json_kind_h202 {
    EmptyText,
    "passkey" | "security-key"
  }

  

@js(#{
    `description`:"`begin`: `primary` (the default, the person's own user handle) or `pqc` (the second handle), where the realm offers a post-quantum passkey beside a classical one. `classical` is the deprecated name of `primary` (#2444): still accepted, read as `primary`, and never answered."
  }) @hoisted union post_account_api_keys_b_application_json_lane_h204 {
    EmptyText,
    "primary" | "pqc" | "classical"
  }

  

@js(#{
    `description`:"`begin`: `classical` retries with the classical algorithms only, where `enrol.pending.fallback.classical` says the realm allows it."
  }) @hoisted union post_account_api_keys_b_application_json_algorithms_h206 {
    EmptyText,
    "classical"
  }

  

  

@js(#{`description`:"`finish`: the pending enrolment the ceremony answers."}) @hoisted union post_account_api_keys_b_application_json_enrolment_id_h209 {
    EmptyText,
    StringMin1Max4096Matchinga5aa8a
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/keys",
  "post",
  #{
    `operationId`:"enrolKey",
    `tags`:#["Passkeys"],
    `summary`:"Begins, finishes or cancels adding a passkey",
    `description`:"`begin` mints a challenge and holds it (the policy and the `lane`, #643, checked at the door; `algorithms: classical`, #944, the classical retry, refused where the realm forbids a classical passkey); `finish` verifies the browser's registration with the sign-in screen's address rules and answers `go` naming the new passkey; `cancel` drops the waiting one. A refusal carries the page's `view`, except a browser error reported with its own `capabilities` property while the classical retry is offered (#961): that enrolment stays and the answer carries no view. `role` is accepted and ignored since #1135: a passkey carries no role, and the realm decides how every key may be used. `enrol.allowed` says whether the realm accepts a new passkey for any use.\n\nThe door of the portal's `POST /portal/keys`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/keys",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"cancel"}}}}
  })
op `enrolKey`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_keys_b_application_json_action_h198;
    `role`?: post_account_api_keys_b_application_json_role_h200;
    `kind`?: post_account_api_keys_b_application_json_kind_h202;
    `lane`?: post_account_api_keys_b_application_json_lane_h204;
    `algorithms`?: post_account_api_keys_b_application_json_algorithms_h206;
    `enrolment_id`?: post_account_api_keys_b_application_json_enrolment_id_h209;
    @js(#{
      `description`:"`finish`: the browser's ceremony result, as JSON.",
      `maxLength`:65536
    }) `credential`?: string
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc4,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc414,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc414,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/keys/remove",
  "post",
  #{
    `operationId`:"removeKey",
    `tags`:#["Passkeys"],
    `summary`:"Removes one of your passkeys",
    `description`:"Refused where it would leave you no way to sign in. Your relying parties are told over CAEP, and every session the passkey signed in ends (`sessionsEnded` counts them, #722); your other sessions stay.\n\nThe door of the portal's `POST /portal/remove-key`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/remove-key",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`credentialId`:"no-such-id"}}}}
  })
op `removeKey`(`requestBody/content/application~1json/schema`: {
    `credentialId`?: EmptyTextOrStringMin1Max4096Matchinga5aa8a
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: WithAcrValuesPromptMaxAge; 
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `sessionsEnded`?: integer
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc414,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/keys/rename",
  "post",
  #{
    `operationId`:"renameKey",
    `tags`:#["Passkeys"],
    `summary`:"Renames one of your passkeys",
    `description`:"At most 60 characters, no control characters; an empty name puts the default back.\n\nThe door of the portal's `POST /portal/rename-key`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/rename-key",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`credentialId`:"no-such-id",`label`:"example"}}}}
  })
op `renameKey`(`requestBody/content/application~1json/schema`: {
    `credentialId`?: EmptyTextOrStringMin1Max4096Matchinga5aa8a;
    @js(#{
      `description`:"Its new name; empty puts the default back.",
      `maxLength`:200
    }) `label`?: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc414,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/mfa",
  "get",
  #{
    `operationId`:"getMfa",
    `tags`:#["Authenticator app"],
    `summary`:"Your authenticator app, emailed factor and recovery codes",
    `description`:"`totp`: whether an authenticator app is set up (and its algorithm, digits, period, when set up and last used) and whether one is offered. `setup`: an enrolment in progress — the QR code as a `data:` image, the secret grouped for typing, the issuer and the parameters — derived from the pending secret on every call. `doors`: the password-only doors that refuse your own password. `emailFactor`: the emailed second factor, or null where none is offered. `codes`: your recovery codes' state — never the codes, of which only hashes are stored.\n\nThe door of the portal's `GET /portal/mfa`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/mfa"
  })
op `getMfa`(`responses/200/content/application~1json/schema`: WithUsernameVerifiesCredentialsTotpEtc8,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{
    `description`:"The step: `start` an authenticator app, `confirm` it with a code, `remove` it; `hotp-start`, `hotp-confirm`, `hotp-resync` (two consecutive codes) or `hotp-remove` a one-time code token (RFC 4226); `yubiotp-start`, `yubiotp-confirm` or `yubiotp-remove` a YubiKey OTP, or `yubiotp-claim` one an administrator imported (`serial` and `code`); `generate-codes`, `confirm-codes` or `discard-codes` a set of recovery codes; `email-factor-on` or `email-factor-off`."
  }) @hoisted union post_account_api_mfa_b_application_json_action_h255 {
    EmptyText,
    "start" | "confirm" | "remove" | "hotp-start" | "hotp-confirm" | "hotp-resync" | "hotp-remove" | "yubiotp-start" | "yubiotp-confirm" | "yubiotp-remove" | "yubiotp-claim" | "generate-codes" | "confirm-codes" | "discard-codes" | "email-factor-on" | "email-factor-off"
  }

  

@js(#{
    `description`:"For `email-factor-on`: a mailed `code` or a sign-in `link`."
  }) @hoisted union post_account_api_mfa_b_application_json_kind_h257 {EmptyText, "code" | "link"}

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/mfa",
  "post",
  #{
    `operationId`:"changeMfa",
    `tags`:#["Authenticator app"],
    `summary`:"Sets up, confirms or removes your second factors",
    `description`:"`start` mints a secret and holds it (ask the view for the QR code); `confirm` checks a code from the app (rate limited) and enrols it; `remove` takes it off, and ends every session its codes signed in (`sessionsEnded`, #722). `hotp-start`, `hotp-confirm` and `hotp-remove` do the same for a counter-based one-time code token (RFC 4226, #1955) — the view's `hotp.setup` carries its otpauth://hotp QR code and the `ykman` command that programs a YubiKey's OTP slot — and `hotp-resync` brings back a token pressed too often from two consecutive codes (`code`, `code2`; rate limited). `yubiotp-start` and `yubiotp-confirm` do the same for a YubiKey OTP slot (Yubico's published OTP, #1955 P5): the view's `yubiotp.setup` carries the `ykman` command, shown once and not logged, and `code` is the OTP the key types (up to 48 modhex characters). `yubiotp-claim` takes `serial` and `code` for a token an administrator imported. `yubiotp-remove` takes it off. `generate-codes` answers a set of recovery codes ONCE, in `view.fresh`, and stores nothing; `confirm-codes` stores their hashes; `discard-codes` throws the pending set away. `email-factor-on` (with `kind`) and `email-factor-off` opt in and out of the emailed second factor. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/mfa`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many codes tried; try again later.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/mfa",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"confirm",`code`:"000000"}}}}
  })
op `changeMfa`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_mfa_b_application_json_action_h255;
    `kind`?: post_account_api_mfa_b_application_json_kind_h257;
    @js(#{`description`:"For `confirm` and `hotp-confirm`: the code the app or token shows; for `hotp-resync`, the first of two consecutive codes; for `yubiotp-confirm` and `yubiotp-claim`, the OTP the YubiKey types (32 to 48 modhex characters).",`maxLength`:64}) `code`?: string;
    @js(#{`description`:"For `hotp-resync`: the code the token showed next.",`maxLength`:32}) `code2`?: string;
    @js(#{`description`:"For `yubiotp-claim`: the serial of a YubiKey OTP an administrator imported.",`maxLength`:64}) `serial`?: string;
    @js(#{
      `description`:"For `confirm-codes` and `discard-codes`: the pending set's handle, from `generate-codes`'s answer.",
      `maxLength`:128
    }) `handle`?: string
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: WithAcrValuesPromptMaxAge; 
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithUsernameVerifiesCredentialsTotpEtc8;
    `sessionsEnded`?: integer
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc411,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc411,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/signing-key",
  "get",
  #{
    `operationId`:"getSigningKeys",
    `tags`:#["Signing keys"],
    `summary`:"Your signing key pairs and TLS client certificates",
    `description`:"`profiles`: RFC 7523's JWT and RFC 7522's SAML key pairs — for each, `held.keys` (every key pair you hold, newest first: its `handle` — kid or thumbprint —, label, state, expiry and certificate), the issuers you may assert as, and `atCap` (you hold `maxPerPerson` valid ones, `pki.personSigningKeyMax`). `tls`: your TLS client certificates, where one signs you in, and what the form offers. `offered` (`pki.personSelfService`) and `issuable` (a certificate authority exists) say whether you may generate. No private key is ever in this answer.\n\nThe door of the portal's `GET /portal/signing-key`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/signing-key"
  })
op `getSigningKeys`(`responses/200/content/application~1json/schema`: WithUsernameEntryHoldsAnyEtc11,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{
    `description`:"`generate` a signing key pair (for `purpose`) or `revoke` one of yours (by `handle`); `generate-tls-client` or `revoke-tls-client` a TLS client certificate."
  }) @hoisted union post_account_api_signing_key_b_application_json_action_h291 {
    EmptyText,
    "generate" | "revoke" | "generate-tls-client" | "revoke-tls-client"
  }

  

// The key algorithms are the PKI's, written at build time (#2694): a
// signing key pair (`generate`) may be any the realm's floors admit, which
// `GET /account-api/signing-key` lists per profile as `keyAlgs`, post-quantum
// ones among them; a TLS client certificate is held to its own four.
@js(#{
    `$enumFrom`:#{`module`:"common/crypto_impl/algorithm_registry.js",`export`:"PKI_KEY_ALGORITHMS"}
  }) @hoisted scalar PkiKeyAlgorithmId extends string;

@js(#{`description`:"For `generate-tls-client` (rsa-2048, rsa-3072, ec-p256 or ec-p384) and `generate` (one of the profile's `keyAlgs`; empty is the certificate authority's): the key algorithm."}) @hoisted union post_account_api_signing_key_b_application_json_key_alg_h293 {
    EmptyText,
    PkiKeyAlgorithmId
  }

  

@js(#{`description`:"For `revoke` and `revoke-tls-client`: why."}) @hoisted union post_account_api_signing_key_b_application_json_reason_h295 {
    EmptyText,
    "cessationOfOperation" | "keyCompromise"
  }

  

@js(#{
    `description`:"For `generate` and `revoke`: RFC 7523's `jwt` key pairs (the default) or RFC 7522's `saml` ones."
  }) @hoisted union post_account_api_signing_key_b_application_json_purpose_h297 {
    EmptyText,
    "jwt" | "saml"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/signing-key",
  "post",
  #{
    `operationId`:"changeSigningKeys",
    `tags`:#["Signing keys"],
    `summary`:"Generates or revokes a signing key or TLS certificate",
    `description`:"`generate` ADDS a key pair for `purpose` from this realm's Issuing CA, named by `label` (refused at the cap); `revoke` revokes one of yours by `handle`, with `reason`: its certificate goes on the CRL and the key stops being accepted. `generate-tls-client` issues a TLS client certificate; `revoke-tls-client` revokes one of yours. Both generations answer the private key (unencrypted PKCS#8 PEM) and the certificate chain ONCE, in `view.fresh.files.key` and `view.fresh.files.chain` (base64). Both generations are refused (403) where self-service is off, and rate limited. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/signing-key`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many generations; try again later.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"Issued and then lost; nothing usable was kept.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/signing-key",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"revoke",`handle`:"no-such-id"}}}}
  })
op `changeSigningKeys`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_signing_key_b_application_json_action_h291;
    @js(#{
      `description`:"For `generate`: what you call the key pair. For `generate-tls-client`: what you call the device.",
      `maxLength`:80
    }) `label`?: string;
    @js(#{
      `description`:"For `revoke`: the key pair's `kid` (RFC 7523) or certificate thumbprint (RFC 7522), one of yours.",
      `maxLength`:128,
      `pattern`:"^[A-Za-z0-9_:-]*$"
    }) `handle`?: string;
    `key_alg`?: post_account_api_signing_key_b_application_json_key_alg_h293;
    @js(#{
      `description`:"For `revoke-tls-client`: the certificate's serial, one of yours.",
      `maxLength`:80,
      `pattern`:"^[0-9A-Fa-f:]*$"
    }) `serial`?: string;
    `reason`?: post_account_api_signing_key_b_application_json_reason_h295;
    `purpose`?: post_account_api_signing_key_b_application_json_purpose_h297;
    @js(#{`minItems`:1,`maxItems`:16,`description`:"For `generate-tls-client`: the serials of your valid TLS client certificates this one replaces. Each is revoked in the same act and stops counting toward your cap at once (#2373)."}) `replaces`?: (string)[]
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: WithAcrValuesPromptMaxAge; 
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithUsernameEntryHoldsAnyEtc11
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc417,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc417,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc417,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc417,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/certificates",
  "get",
  #{
    `operationId`:"getCertificates",
    `tags`:#["Certificates"],
    `summary`:"Your certificates and the enrollment credentials you hold",
    `description`:"The certificates ACME, EST and SCEP issued for your entry, your ACME account binding keys and SCEP challenge passwords (never their secrets), the EST and SCEP profiles you may ask for, the host names registered on your entry, and the addresses of each family in this realm. A family turned off is null.\n\nThe door of the portal's `GET /portal/certificates`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/certificates"
  })
op `getCertificates`(`responses/200/content/application~1json/schema`: WithNameResolvedReasonsEtc12,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{`description`:"What to do."}) @hoisted union post_account_api_certificates_b_application_json_action_h315 {
    EmptyText,
    "create-eab" | "delete-eab" | "create-challenge" | "delete-challenge" | "revoke"
  }

  

// The profiles are `common/enrollment_profiles.js`'s, written at build time
// (#1579): the nine an enrollment protocol issues and the device's.
@js(#{
    `$enumFrom`:#{`module`:"common/enrollment_profiles.js",`export`:"CHALLENGE_PROFILE_IDS"}
  }) @hoisted scalar ChallengeProfileId extends string;

@js(#{`description`:"The profile a new SCEP challenge is for."}) @hoisted union post_account_api_certificates_b_application_json_profile_h317 {
    EmptyText,
    ChallengeProfileId
  }

  

@js(#{`description`:"The RFC 5280 reason for a revocation."}) @hoisted union post_account_api_certificates_b_application_json_reason_h319 {
    EmptyText,
    "unspecified" | "keyCompromise" | "affiliationChanged" | "superseded" | "cessationOfOperation"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/certificates",
  "post",
  #{
    `operationId`:"changeCertificates",
    `tags`:#["Certificates"],
    `summary`:"Makes or deletes an enrollment credential, or revokes a certificate",
    `description`:"`create-eab` and `create-challenge` (rate limited) make an ACME account binding key or a SCEP challenge password for your entry; its secret is in the answer's `view.fresh`, ONCE. `delete-eab` and `delete-challenge` remove an unused one of yours; `revoke` revokes a certificate issued for you. Anything that is not yours is answered as not found.\n\nThe door of the portal's `POST /portal/certificates`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"You hold no such credential or certificate.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many made; try again later.",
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
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/certificates",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"delete-eab",`kid`:"no-such-id"}}}}
  })
op `changeCertificates`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_certificates_b_application_json_action_h315;
    @js(#{
      `description`:"The account binding key to delete.",
      `maxLength`:600,
      `pattern`:"^[A-Za-z0-9_-]*$"
    }) `kid`?: string;
    @js(#{
      `description`:"The challenge password to delete.",
      `maxLength`:600,
      `pattern`:"^[A-Za-z0-9_-]*$"
    }) `id`?: string;
    `profile`?: post_account_api_certificates_b_application_json_profile_h317;
    @js(#{
      `description`:"The serial of the certificate to revoke.",
      `maxLength`:80,
      `pattern`:"^[0-9A-Fa-f:]*$"
    }) `serial`?: string;
    `reason`?: post_account_api_certificates_b_application_json_reason_h319
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: WithAcrValuesPromptMaxAge; 
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithNameResolvedReasonsEtc12
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc412,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/app-passwords",
  "get",
  #{
    `operationId`:"getAppPasswords",
    `tags`:#["App passwords"],
    `summary`:"Your app passwords, and the doors that need one",
    `description`:"Which of the five password-only doors refuse your own password (`doors`), the door table, the app passwords you hold (never their values), and whether making one is on.\n\nThe door of the portal's `GET /portal/app-passwords`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/app-passwords"
  })
op `getAppPasswords`(`responses/200/content/application~1json/schema`: WithUsernameDoorsDoorTableEtc10,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{`description`:"`create` makes one; `revoke` ends the one `id` names."}) @hoisted union post_account_api_app_passwords_b_application_json_action_h377 {
    EmptyText,
    "create" | "revoke"
  }

  

  

  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/app-passwords",
  "post",
  #{
    `operationId`:"changeAppPasswords",
    `tags`:#["App passwords"],
    `summary`:"Makes or revokes one of your app passwords",
    `description`:"`create` (rate limited) makes one for the doors whose `door_<id>` is on; the password is in the answer's `view.fresh`, ONCE. `revoke` ends the one `id` names; an id that is not yours is answered as not found.\n\nThe door of the portal's `POST /portal/app-passwords`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"You hold no app password with that id.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many made; try again later.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/app-passwords",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"revoke",`id`:"NOSUCHID"}}}}
  })
// A `door_<id>` member per door of `common/app_password_doors.js`, written at
// build time (#1579), so a door is added in one place.
op `changeAppPasswords`(@js(#{
    `$membersFrom`:#{
      `module`:"common/app_password_doors.js",
      `export`:"DOOR_IDS",
      `prefix`:"door_",
      `describe`:"Accept the new password at the {id} door.",
      `member`:#{
        `anyOf`:#[
          #{`type`:"string",`const`:""},
          #{`type`:"string",`enum`:#["0","1","true","false","on","off","yes","no"]}
        ]
      }
    }
  }) `requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_app_passwords_b_application_json_action_h377;
    @js(#{
      `description`:"What the new password is for, in your words.",
      `maxLength`:200
    }) `name`?: string;
    @js(#{
      `description`:"The id of the app password to revoke.",
      `maxLength`:8,
      `pattern`:"^[A-Za-z2-7]*$"
    }) `id`?: string
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: WithAcrValuesPromptMaxAge; 
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithUsernameDoorsDoorTableEtc10
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc49,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc49,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc49,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/kerberos",
  "get",
  #{
    `operationId`:"getKerberos",
    `tags`:#["Kerberos"],
    `summary`:"Your Kerberos principal and its keys",
    `description`:"Whether this realm has a KDC and you are a principal in it, the principal, and in product mode the keys' kvno and encryption types; `disabled` for an account no keytab is made for.\n\nThe door of the portal's `GET /portal/kerberos`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/kerberos"
  })
op `getKerberos`(`responses/200/content/application~1json/schema`: WithKdcPersonPrincipalEtc7,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{`description`:"`keytab`, the one thing this page does."}) @hoisted union post_account_api_kerberos_b_application_json_action_h399 {EmptyText, "keytab"}

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/kerberos",
  "post",
  #{
    `operationId`:"makeKeytab",
    `tags`:#["Kerberos"],
    `summary`:"Makes you a keytab from your own password",
    `description`:"Re-proves the password (rate limited in the budget the password change shares), derives the keys from it and checks them against the KDC's. The keytab is in the answer's `view.made`, base64, ONCE: nothing can show it again. Nothing about the account changes.\n\nThe door of the portal's `POST /portal/kerberos`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; try again later.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/kerberos",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"keytab",`current`:"not-the-password"}}}}
  })
op `makeKeytab`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_kerberos_b_application_json_action_h399;
    @js(#{
      `description`:"Your password: the keytab is derived from it, and it re-proves you.",
      `maxLength`:1024
    }) `current`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithKdcPersonPrincipalEtc7
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc47,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc47,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/delegate",
  "get",
  #{
    `operationId`:"getDelegate",
    `tags`:#["Who may act for you"],
    `summary`:"Who may act for you",
    `description`:"`mayAct`, the DN named in your entry's stsMayAct (every access token about you carries it as RFC 8693 may_act), `delegate.kind` (`person` or `application`, null where the DN names no entry any more), and `notDelegated`, whether your account refuses delegation.\n\nThe door of the portal's `GET /portal/delegate`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/delegate"
  })
op `getDelegate`(`responses/200/content/application~1json/schema`: WithMayActDelegateNotDelegated,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{`description`:"`set` names the delegate; `clear` removes it."}) @hoisted union post_account_api_delegate_b_application_json_action_h408 {
    EmptyText,
    "set" | "clear"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/delegate",
  "post",
  #{
    `operationId`:"setDelegate",
    `tags`:#["Who may act for you"],
    `summary`:"Names, or clears, who may act for you",
    `description`:"Writes stsMayAct on your own entry: a person or an application of this realm, by DN. A token exchange presenting a token about you is then refused for any other actor.\n\nThe door of the portal's `POST /portal/delegate`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/delegate",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"clear"}}}}
  })
op `setDelegate`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_delegate_b_application_json_action_h408;
    @js(#{
      `description`:"The DN of a person or an application in this realm, for `action=set`.",
      `maxLength`:1024
    }) `delegate`?: string
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc4,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithMayActDelegateNotDelegated
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/delegate/candidates",
  "get",
  #{
    `operationId`:"findDelegateCandidates",
    `tags`:#["Who may act for you"],
    `summary`:"Finds people you may name, by part of their username",
    `description`:"The people of this realm whose username (`uid`, the RDN value of their entry) contains `q`, at least three characters: native people only — never one a federation partner's or a consumer provider's sign-in created — and never you, a disabled account, a service account, a group or an application. At most ten, each `{ uid, cn, dn }` and nothing else; `more` says more matched, and a narrower `q` finds them. Naming one is POST /account-api/delegate with its `dn`.\n\nThe door of the portal's `GET /portal/delegate/candidates`.",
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
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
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
    `x-mirrors`:"GET /portal/delegate/candidates"
  })
op `findDelegateCandidates`(@js(#{`maxLength`:256}) `parameters/0/schema`: string,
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
  

  

  

@hoisted union get_account_api_self_issued_p1_h413 {
    EmptyText,
    "published" | "authorized" | "changed"
  }

  

  

@hoisted union get_account_api_self_issued_p2_h416 {
    EmptyText,
    StringMatchinga3848a
  }

@endpoint("/account-api/self-issued",
  "get",
  #{
    `operationId`:"getSelfIssued",
    `tags`:#["Self-issued IDs"],
    `summary`:"The wallet keys that sign you in with SIOPv2",
    `description`:"`subjects`: each enrolled self-issued subject (a DID or a JWK thumbprint), its label, when and by whom it was enrolled, and how (`proof`: `wallet`, proved by you, or `admin`, by an administrator), whether it is your preferred DID (`preferred`, #693), and where the key came from (`location`: `{ kind, value }` — `web`, the web wallet at that address; `app`, a wallet app, by the name it reported or ''; `dc_api`, your browser, by its origin or ''; `admin`; or null, not recorded), and where its DID document is (`didDocumentUrl`, a did:web's published address, or `didResolved`, a did:jwk or did:key resolved from the identifier at /portal/self-issued/did). `enabled`: whether the self-issued sign-in is on; `turnOn`, where it is off: the setting (`setting`) and environment variable (`env`) that turn it on, whether you may change it (`administrator`: you hold Admin Write in this realm) and, if you may, the console page that does (`page`); null where it is on. `didClaim`: whether the preferred DID may be released as the `did` claim here. A key is enrolled by proving it, at /authn/wallet?siop=1&enrol=1, which comes back with `enrolled=1`; `notice` then says so. Where the directory holds no entry for the person the token names it is refused (STS-PORTAL-0616) rather than answered as an empty list. `published` (#1291): whether this realm publishes a did:web for you (`enabled`), who holds its key (`custody`: `wallet`, `realm` or `download`), how many you may hold (`maxPerPerson`) and hold now (`active`), whether you may publish one more (`canPublish`), and each one you hold (`dids`): its `rid`, `did`, `documentUrl`, `custody`, `state` (`active`, `deactivated`), `proof`, `preferred`, `currentVersion`, any change waiting for its new key (`pending`) and its `versions`, each with its keys and what authorized it. A wallet act that just finished comes back with `did` (`published`, `authorized` or `changed`), and `notice` says so.\n\nThe door of the portal's `GET /portal/self-issued`.",
    `parameters`:#[
      #{
        `name`:"enrolled",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"`1` when the wallet sign-in has just enrolled a subject.",
        `example`:"1"
      },
      #{
        `name`:"did",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A published DID's wallet act that has just finished (#1291): `published`, `authorized` (the change's first proof; prove the new key next) or `changed`."
      },
      #{
        `name`:"rid",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The published DID that act was about."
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"The directory holds no entry for the token's person (STS-PORTAL-0616).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/self-issued"
  })
op `getSelfIssued`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`enum`:#["1"]}]}}) `parameters/0/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`enum`:#["published","authorized","changed"]}]}}) `parameters/1/schema`: unknown,
  @js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`pattern`:"^[A-Za-z0-9_-]{22}(?:[A-Za-z0-9_-]{12})?$"}]}}) `parameters/2/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithEnabledTurnOnLoginHintEtc8,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{
    `description`:"`remove` (the default) takes the subject off; `prefer` marks it as your preferred DID (#693), and `unprefer` clears the mark."
  }) @hoisted union post_account_api_self_issued_b_application_json_action_h422 {
    EmptyText,
    "remove" | "prefer" | "unprefer"
  }

@endpoint("/account-api/self-issued",
  "post",
  #{
    `operationId`:"removeSelfIssued",
    `tags`:#["Self-issued IDs"],
    `summary`:"Removes a self-issued subject of yours, or marks one as your preferred DID",
    `description`:"`remove` (the default): the subject no longer signs you in. One that is not enrolled for you is refused. `prefer` (#693): marks one DID you PROVED with your wallet as your preferred one — the one a client you consent to may be told as the `did` claim, where the realm releases it (`oauth2.didClaim`); a subject an administrator added, or a JWK thumbprint, is refused (STS-PORTAL-0615). `unprefer` clears the mark. Removing the preferred subject clears it too.\n\nThe door of the portal's `POST /portal/self-issued`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/self-issued",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"remove",`subject`:"did:jwk:no-such-subject"}}}}
  })
op `removeSelfIssued`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_self_issued_b_application_json_action_h422;
    @js(#{`maxLength`:2048,`description`:"The enrolled subject, from the list."}) `subject`: string
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc5,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc413,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@hoisted union get_account_api_self_issued_did_p0_h433 {
    EmptyText,
    StringMax2048
  }

@endpoint("/account-api/self-issued/did",
  "get",
  #{
    `operationId`:"getSelfIssuedDidDocument",
    `tags`:#["Self-issued IDs"],
    `summary`:"The DID document of one of your enrolled did:jwk or did:key subjects",
    `description`:"`document`: the DID document of `subject`, resolved from the identifier itself — a did:jwk or did:key is its own document, so nothing is published and nothing is fetched. Only a subject enrolled for you: any other is refused (STS-PORTAL-0618), and a did:web (its document is the one published at its address, linked from the list) or a JWK thumbprint (no DID) is refused (STS-PORTAL-0619). With no `subject`, `{ subject: '', document: null }`.\n\nThe door of the portal's `GET /portal/self-issued/did`.",
    `parameters`:#[
      #{
        `name`:"subject",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"One of your enrolled self-issued subjects: a did:jwk or a did:key. Left out, the page says to choose one.",
        `example`:"did:jwk:no-such-subject"
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"A did:web or a JWK thumbprint, whose document is not the identifier (STS-PORTAL-0619).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"Not one of your enrolled subjects (STS-PORTAL-0618).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/self-issued/did"
  })
op `getSelfIssuedDidDocument`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`maxLength`:2048}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `subject`?: string;
    @js(#{
      `x-free-form`:"A DID document as the DID's method resolved it (W3C DID Core), or null: its verification methods and services are the DID controller's to state.",
      `description`:"A DID document as the DID's method resolved it (W3C DID Core), or null: its verification methods and services are the DID controller's to state."
    }) `document`?: unknown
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
  }) `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@js(#{
    `description`:"The published DID's random id, from the list; every action but `publish` names one."
  }) @hoisted union post_account_api_self_issued_dids_b_application_json_rid_h436 {
    EmptyText,
    StringMatchinga3848a
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-issued/dids",
  "post",
  #{
    `operationId`:"actOnPublishedDid",
    `tags`:#["Self-issued IDs"],
    `summary`:"Publishes a did:web for you, changes its key, or deactivates it",
    `description`:"A did:web this realm publishes for you (#1291), where it does (`did.personPublishing`). `publish`: a new DID whose key this realm generates — kept sealed in `realm` custody, or answered ONCE as `view.fresh.file` (a private JWK) in `download` custody and never kept. In `wallet` custody a DID is published, and its key changed, by proving keys with your wallet at /authn/wallet?siop=1&enrol=1&did_act=…, and this act refuses those (STS-VC-0173). `add-key` and `rotate-key` of a `realm`-custody DID append a version with a newly generated key, beside or instead of the current ones. `deactivate` ends one: its address answers 410 Gone for good, its history stays resolvable, and it no longer signs you in, nor is it preferred or released. Refusals carry the library's code (STS-VC-0167 to STS-VC-0176).\n\nThe door of the portal's `POST /portal/self-issued/dids`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"Refused: publishing is off, no pinned base in product mode, the cap, the custody, no such DID, or not stored (STS-VC-0167 to STS-VC-0176).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/self-issued/dids",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"deactivate",`rid`:"AAAAAAAAAAAAAAAAAAAAAA"}}}}
  })
op `actOnPublishedDid`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"`publish` a DID whose key this realm generates (`realm` or `download` custody); `add-key` or `rotate-key` of a `realm`-custody DID; `deactivate` one of your DIDs."
    }) `action`: "publish" | "add-key" | "rotate-key" | "deactivate";
    `rid`?: post_account_api_self_issued_dids_b_application_json_rid_h436
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc5,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc413,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/credentials/offerable",
  "get",
  #{
    `operationId`:"getOfferableCredentials",
    `tags`:#["Wallet"],
    `summary`:"The credentials you can put into your own wallet",
    `description`:"`configurations`: each credential configuration this realm's OpenID4VCI issuer offers — its `credential_configuration_id` (`id`), its format, the name its metadata gives it, and whether it names the issuer by DID. `modes`: the two pre-authorized offers, `cross-device` (Appendix H.2) and `deferred` (H.3). `lifetimeSeconds`: how long an offer and its code are honoured (`oid4vci.offerTtlS`). `wallet`: the configured web wallet a link opens, or empty. `batchSize`: how many copies of a credential one issuance gives your wallet, each bound to a different key of the wallet's (`oid4vci.batchSize`, OpenID4VCI 1.0 section 8.2). `issued`: the credentials this realm still records as issued to you, ONE PER ISSUANCE, newest first — each one's `id`, configuration, when it was issued and expires, its `status` (`valid`, `suspended`, `revoked`, `removed` by you, `signed-out` by a global sign-out, `expired`, or `mixed` where its copies differ, with `counts`), whether you can remove it, the last event your wallet reported to the Notification Endpoint (OpenID4VCI 1.0 section 11), and its `copies`: each one's own `id`, `position` of `of`, state, the RFC 7638 thumbprint of the wallet key it is bound to (`keyThumbprint`), the holder's DID where it is DID-bound, and its `statusIndex`. `issued` is one page of issuances (`paging`, moved by `page`, 20 to a page); `paging.total` counts them all. A token whose `sub` and person do not name each other is refused (STS-PORTAL-0617) rather than shown somebody else's history, or nobody's as an empty one.\n\nThe door of the portal's `GET /portal/wallet`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `issued`, newest first. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/wallet"
  })
op `getOfferableCredentials`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: WithConfigurationsModesLifetimeSecondsEtc8,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/credentials/offers",
  "post",
  #{
    `operationId`:"createCredentialOffer",
    `tags`:#["Wallet"],
    `summary`:"Makes a Credential Offer for your own wallet",
    `description`:"A pre-authorized Credential Offer (OpenID4VCI section 4.1, Appendix H.2 or H.3) of one configuration, about YOU — the token's person; nobody else can be named. Answered once, in place: `offer.credentialOffer`, the offer by value (`offer.byValue.offerUri`, an `openid-credential-offer://` URI, and `walletUrl`, the configured web wallet's link) and by reference (`offer.byReference`, whose `offerUri` is short enough for a QR code, e.g. `openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fsts.example%2Foid4vci%2Fcredential-offer%2F3q2-7w...`), when the offer and its code stop being honoured (`expiresAt`), and the Transaction Code (`txCode`, e.g. `40317`) the wallet will ask for — shown to you, never carried in the offer. The offer is made on the sign-on session your token was issued on, which is reported over CAEP as session-presented (OpenID4VCI). The same `offer` is in `view`, for the page. `signingAlg`, optional, is the algorithm the credential is signed with — one of the configuration's `signingAlgs` in the GET, the post-quantum ML-DSA, SLH-DSA and composite drafts among them for the JOSE formats; left out, the configured default.\n\nThe door of the portal's `POST /portal/wallet`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The configuration is not one this issuer offers (STS-PORTAL-0589), or its credentials are not signed with the `signingAlg` asked for (STS-PORTAL-0592).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/wallet",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`configuration`:"no-such-id",`mode`:"cross-device"}}}}
  })
op `createCredentialOffer`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `minLength`:1,
      `maxLength`:2048,
      `description`:"The `credential_configuration_id` to offer, one of `GET /account-api/credentials/offerable`'s."
    }) `configuration`: string;
    @js(#{
      `description`:"`cross-device` (Appendix H.2: issued as soon as the wallet asks) or `deferred` (H.3: the credential endpoint answers a `transaction_id` first)."
    }) `mode`: "cross-device" | "deferred";
    @js(#{
      `description`:"The algorithm the credential is signed with, one of the configuration's `signingAlgs`; left out or empty, the configured `oid4vci.credentialSigningAlgorithm`.",
      `maxLength`:64
    }) `signingAlg`?: string;
    `page`?: EmptyTextOrIntegerFrom1To1000004
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: {`acrValues`?: string; `prompt`?: string; `maxAge`?: numeric}; 
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `offer`?: WithConfigurationIdSigningAlgModeEtc8;
    `view`?: WithConfigurationsModesLifetimeSecondsEtc8
  },
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithConfigurationsModesLifetimeSecondsEtc8
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithConfigurationsModesLifetimeSecondsEtc8
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/credentials/remove",
  "post",
  #{
    `operationId`:"removeIssuedCredential",
    `tags`:#["Wallet"],
    `summary`:"Removes a credential issued to you: every copy, or one",
    `description`:"The credential named by its `id` is revoked. An issuance's `id` (from `issued`) names every copy of it — with batch issuance one issuance gives your wallet several copies, each bound to a different key — and removes each copy still good; a copy's `id` (from that issuance's `copies`) removes that copy alone and leaves the others as they are. Each copy removed has its Token Status List entry set INVALID, which is final and what a verifier reads, is marked revoked in the issued register and no longer signs you in; your relying parties are told once over CAEP (credential-change, revoke). It is NOT deleted from your wallet: neither OpenID4VP nor OpenID4VCI lets an issuer do that, so delete it in the wallet yourself. Only a credential of yours can be named; removing one already removed is answered as done. `scope` says what the id named and `removed` how many copies this act removed; the page's `view` is in the answer.\n\nThe door of the portal's `POST /portal/remove-wallet-credential`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"No credential or issuance of yours has that id (STS-PORTAL-0591).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/remove-wallet-credential",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`id`:"no-such-id"}}}}
  })
op `removeIssuedCredential`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `minLength`:1,
      `maxLength`:64,
      `description`:"An issuance's `id`, from `issued` in `GET /account-api/credentials/offerable`, which removes every copy of it; or one copy's, from its `copies`, which removes that copy alone."
    }) `id`: string;
    `page`?: EmptyTextOrIntegerFrom1To1000004
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `scope`?: string;
    `removed`?: integer;
    `view`?: WithConfigurationsModesLifetimeSecondsEtc8
  },
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithConfigurationsModesLifetimeSecondsEtc8
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/devices",
  "get",
  #{
    `operationId`:"getDevices",
    `tags`:#["Devices"],
    `summary`:"Your devices, and how to register one",
    `description`:"Each device you own: its applications, whether its Native SSO secret is live, its keys and their attestation, how it was registered and when it was last used. Then the key-proof step (`proof`: the challenge held, with the `audience` and `proofTyp` a proof names), the passkeys built into a device that can be linked (`link`) or the link ceremony armed (`linking`), and whether this browser may be remembered.\n\nThe door of the portal's `GET /portal/devices`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/devices"
  })
op `getDevices`(`responses/200/content/application~1json/schema`: WithDevicesPlatformsProofEtc8,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

@js(#{`description`:"What to do; `remove` where none is named."}) @hoisted union post_account_api_devices_b_application_json_action_h520 {
    EmptyText,
    "remove" | "challenge" | "prove" | "cancel-proof" | "link-begin" | "link-finish" | "link-cancel" | "remember-browser"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/devices",
  "post",
  #{
    `operationId`:"actOnDevices",
    `tags`:#["Devices"],
    `summary`:"Registers, links, remembers or removes a device",
    `description`:"`challenge` then `prove` registers a device by a key proof (or an App Attest object); `link-begin` then `link-finish` links a passkey built into it by a fresh assertion; `remember-browser` remembers this browser (a cookie on the answer); `remove` removes a device and its Native SSO secret. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/devices`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/devices",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"remove",`id`:"no-such-id"}}}}
  })
op `actOnDevices`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_devices_b_application_json_action_h520;
    @js(#{`description`:"`remove`: the device.",`maxLength`:64}) `id`?: string;
    @js(#{
      `description`:"`prove`, `link-finish`: the challenge being answered.",
      `maxLength`:128
    }) `challenge`?: string;
    @js(#{
      `description`:"`prove`: the device-key-proof+jwt JWS.",
      `maxLength`:65536
    }) `proof`?: string;
    @js(#{
      `description`:"`prove`: an App Attest key id, beside its object.",
      `maxLength`:128
    }) `app_attest_key_id`?: string;
    @js(#{
      `description`:"`prove`: an App Attest attestation object.",
      `maxLength`:65536
    }) `app_attest_object`?: string;
    @js(#{
      `description`:"`prove`, `link-begin`: an existing device to add the key to; a new device where empty.",
      `maxLength`:64
    }) `device`?: string;
    @js(#{
      `description`:"`link-begin`: the passkey (built into this device) to link.",
      `maxLength`:1400
    }) `credential_id`?: string;
    @js(#{
      `description`:"`link-finish`: the WebAuthn assertion, as JSON.",
      `maxLength`:65536
    }) `credential`?: string;
    @js(#{`description`:"The device's name.",`maxLength`:128}) `label`?: string;
    @js(#{`description`:"`prove`: the key's name.",`maxLength`:128}) `key_label`?: string;
    @js(#{`description`:"The device's platform.",`maxLength`:32}) `platform`?: string;
    @js(#{`description`:"The device's model.",`maxLength`:128}) `model`?: string;
    @js(#{`description`:"The device's operating system.",`maxLength`:128}) `os`?: string
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc4,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithDevicesPlatformsProofEtc8
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

// #1955 P1: THE PERSON'S HARDWARE TOKENS (`portal/account_tokens.ts`).
@hoisted model HardwareTokenPortalCredential {
  @js(#{`description`:"The credential's kind: `fido`, `x509`, or since #1955 P4 `hotp` or `totp` (an imported OATH token), and since P5 `yubico-otp` (later `ssh`, `openpgp`)."}) `kind`: string;
  @js(#{`description`:"Its name, where it has one."}) `label`: string;
  @js(#{`description`:"When it was recorded on the token, ISO 8601."}) `addedAt`: string;
  @js(#{`description`:"Whether the lost-key act retired it."}) `retired`: boolean;
  @js(#{`description`:"The signature algorithm recorded for it, when the door that wrote it named one (an ML-DSA passkey's COSE algorithm). Absent where the credential has none."}) `algorithm`?: string
}

@hoisted model HardwareTokenPortalRow {
  @js(#{`description`:"The token's register key, `<vendor>/<serial>`: what `actOnTokens` names."}) `key`: string;
  `vendor`: string;
  @js(#{`description`:"The serial its attestation named."}) `serial`: string;
  `model`: string;
  @js(#{`description`:"How it is made, where its evidence says; empty where it does not."}) `formFactor`: string;
  @js(#{`description`:"Whether attestation evidence is recorded for it (always, today: a serial is recorded only from attestation)."}) `attested`: boolean;
  @js(#{`description`:"`active` or `lost`."}) `status`: string;
  @js(#{`description`:"When it was reported lost, or empty."}) `lostAt`: string;
  @js(#{`description`:"What was reported: `lost` or `stolen`; empty where nothing was (#3147)."}) `lossReason`: string;
  @js(#{`description`:"Whether the device is refused in this realm now: reported lost or stolen, and not unblocked since."}) `blocked`: boolean;
  @js(#{`description`:"When an administrator unblocked it, or empty."}) `unblockedAt`: string;
  `registeredAt`: string;
  @js(#{`description`:"The caller's own credentials on it."}) `credentials`: (HardwareTokenPortalCredential)[]
}

// #1955 P2: an escrowed piv-key-management certificate of the caller's, and
// the realm's PIV rules the enrolment form draws.
@hoisted model PivEscrowedPortalRow {
  @js(#{`description`:"The certificate's serial, lower-case hex: what `recover-key` and `attach-key` name."}) `serialHex`: string;
  `profile`: string;
  `subject`: string;
  `notAfter`: string;
  `issuedAt`: string;
  @js(#{`description`:"Whether the certificate was revoked; its escrowed key is still recoverable."}) `revoked`: boolean
}

@hoisted model PivPortalRules {
  @js(#{`description`:"The PIV slot profiles this realm's EST may issue (est.allowedProfiles)."}) `profiles`: (string)[];
  @js(#{`description`:"Whether a PIV profile needs a YubiKey PIV attestation (piv.requireAttestation)."}) `requireAttestation`: boolean;
  @js(#{`description`:"Whether piv-key-management keys may be escrowed (piv.keyEscrow)."}) `keyEscrow`: boolean
}

// The escrow attach menu's option. The menu is drawn whole (#313): a
// `<select>` is chosen from, so it is not the paged table.
@hoisted model HardwareTokenChoice {
  @js(#{`description`:"The token's register key, `<vendor>/<serial>`."}) `key`: string;
  `vendor`: string;
  @js(#{`description`:"The serial its attestation named."}) `serial`: string;
  `model`: string
}

@hoisted model HardwareTokensPortalView {
  @js(#{`description`:"One page of the tokens the caller holds or has a credential on, newest first, twenty a page (`tokensPage`)."}) `tokens`: (HardwareTokenPortalRow)[];
  @js(#{`description`:"Which page of `tokens` this is."}) `tokensPaging`: WithPagePagesPerEtc4;
  @js(#{`description`:"Every token that is not lost, for the escrow attach menu, which is drawn whole. Only what an option shows."}) `tokenChoices`: (HardwareTokenChoice)[];
  @js(#{`description`:"The caller's escrowed piv-key-management certificates (#1955 P2), newest first; never a key."}) `escrowed`: (PivEscrowedPortalRow)[];
  @js(#{`description`:"The certificates issued to the caller under a PIV profile (#2299), newest first; never a key."}) `pivCertificates`: (PivCertificatePortalRow)[];
  @js(#{`description`:"What the PIV enrolment form may issue here."}) `piv`: PivPortalRules;
  @js(#{`description`:"`enrol-piv`'s answer only: the certificate issued, drawn once."}) `issued`?: PivIssuedPortal;
  @js(#{`description`:"`recover-key`'s answer only: the escrowed key and its certificate, drawn once."}) `recovered`?: PivRecoveredPortal
}

@hoisted model PivCertificatePortalRow {
  @js(#{`description`:"The certificate's serial, lower-case hex."}) `serialHex`: string;
  @js(#{`description`:"The PIV profile it was issued under: piv-auth, piv-sign, piv-key-management or piv-card-auth."}) `profile`: string;
  @js(#{`description`:"Its subject, RFC 4514."}) `subject`: string;
  @js(#{`description`:"The key's algorithm, as the request named it; empty where it was not recorded."}) `keyAlg`: string;
  @js(#{`description`:"When it expires, ISO 8601."}) `notAfter`: string;
  @js(#{`description`:"When it was issued, ISO 8601."}) `issuedAt`: string;
  @js(#{`description`:"valid, revoked or expired."}) `status`: string
}

// One of the person's PIV certificates, as the console's certificate details
// dialog draws one (#2302): `CertificateViews.ownDetailsView()`.
@hoisted model PivCertificateDetails {
  `ok`: boolean;
  `realm`: string;
  `appearances`: (WithLabelWhere)[];
  `pqc`?: NullableObject38;
  `fingerprint`?: string;
  `certificate`?: `WithFingerprintPemSummary`;
  `chain`?: ({
    `position`?: integer;
    `fingerprint`?: string;
    `subject`?: string;
    `issuer`?: string;
    `role`?: string;
    `signatureValid`?: NullableBoolean;
    `signedBy`?: NullableString;
    `expired`?: boolean;
    `notYetValid`?: boolean;
    `issuerMayCertify`?: NullableBoolean;
    `anchor`?: NullableString;
    `certificate`?: `WithFingerprintPemSummary`
  })[];
  `chainStatus`?: string;
  `chainReason`?: NullableString;
  `chainTrusted`?: boolean
}

@hoisted model PivIssuedPortal {
  @js(#{`description`:"The issued certificate's serial, lower-case hex."}) `serialHex`: string;
  `profile`: string;
  @js(#{`description`:"The certificate, PEM: import it with ykman piv certificates import."}) `certificatePem`: string;
  @js(#{`description`:"The issuing chain, PEM, nearest first."}) `chainPem`: (string)[];
  @js(#{`description`:"Whether a YubiKey PIV attestation of the key verified."}) `attested`: boolean;
  @js(#{`description`:"The hardware token it was recorded on, `<vendor>/<serial>`, or empty."}) `token`: string
}

@hoisted model PivRecoveredPortal {
  `serialHex`: string;
  @js(#{`description`:"The escrowed private key, PEM. Sent with Cache-Control: no-store; keep it as you would the card."}) `privateKeyPem`: string;
  `certificatePem`: string;
  `chainPem`: (string)[]
}

@endpoint("/account-api/tokens",
  "get",
  #{
    `operationId`:"getTokens",
    `tags`:#["Devices"],
    `summary`:"Your hardware tokens",
    `description`:"Each physical security key or smart card this realm recorded you as holding, from its attestation: its vendor, serial, model and form factor, whether it is active or was reported lost, and your credentials on it. `tokens` is one page of twenty, newest first, moved by `tokensPage` and described by `tokensPaging`. `tokenChoices` is every token that is not lost, for the escrow attach menu.\n\nThe door of the portal's `GET /portal/tokens`.",
    `parameters`:#[
      #{
        `name`:"tokensPage",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `tokens`, newest first. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/tokens"
  })
op `getTokens`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: HardwareTokensPortalView,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/tokens-and-keys",
  "get",
  #{
    `operationId`:"getTokensAndKeys",
    `tags`:#["Devices"],
    `summary`:"Your tokens and keys",
    `description`:"The view of `GET /account-api/tokens` (one page of your hardware tokens, the PIV profiles and your escrowed keys), for the portal's Tokens and keys page (#2053), whose tabs also draw `GET /account-api/mfa`, `GET /account-api/openpgp` and `GET /account-api/ssh/certificates`. `tokensPage` moves the hardware-token table.",
    `parameters`:#[
      #{
        `name`:"tokensPage",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `tokens`, newest first. Clamped to the last.",
        `example`:1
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/tokens-and-keys"
  })
op `getTokensAndKeys`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: HardwareTokensPortalView,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;


@js(#{`description`:"What to do; `lost` where none is named. `claim` (#1955 P4) takes an imported one-time code token by its serial and a code it shows now."}) @hoisted union post_account_api_tokens_b_application_json_action {
    EmptyText,
    "lost",
    "claim",
    "enrol-piv",
    "recover-key",
    "attach-key"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/tokens",
  "post",
  #{
    `operationId`:"actOnTokens",
    `tags`:#["Devices"],
`summary`:"Reports one of your hardware tokens lost, claims an imported token, enrols a PIV certificate, or recovers an escrowed key",
    `description`:"`claim` (#1955 P4) takes a one-time code token an administrator imported from its vendor's PSKC file: give the `serial` printed on it and a `code` it shows now (rate limited, one refusal for a wrong serial and a wrong code alike), and it becomes your second factor with that code spent. `lost` reports the token lost or stolen (`reason`), blocks it in this realm so that nobody can register or sign in with it until an administrator unblocks it, and retires every credential on it: its passkeys are removed, its certificates revoked (keyCompromise), a CAEP credential-change is sent for each, and the sign-on sessions they signed in end. `enrol-piv` issues you a PIV slot certificate (`profile`) from a certificate request (`csr`) and, optionally, its YubiKey PIV attestation: the slot's attestation certificate (`attestationCertificate`) and the f9 attestation certificate (`attestationIssuer`). `recover-key` answers your escrowed piv-key-management key for certificate `serial`. `attach-key` notes which of your tokens (`key`) the escrowed key of certificate `serial` was loaded on, so reporting the token lost revokes it. Each asks for a recent sign-in. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/tokens`.",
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
      `404`:#{
        `description`:"No such token is held by you.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The token was already reported lost, or the person already holds as many certificates as the realm allows.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The certificate could not be issued or recorded, or an escrowed key could not be opened.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/tokens",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"lost",`key`:"yubico/no-such-serial"}}}}
  })
op `actOnTokens`(`requestBody/content/application~1json/schema`: {
    `action`?: post_account_api_tokens_b_application_json_action;
    @js(#{`description`:"`lost` and `attach-key`: the token's key, `<vendor>/<serial>`. `lost` also takes the key its OATH import was given, `<vendor>/<serial>/<key id>`.",`maxLength`:200}) `key`?: string;
    @js(#{`description`:"`lost`: what happened to it; `lost` where none is given."}) `reason`?: "lost" | "stolen";
    @js(#{`description`:"`lost`, with no `key`: one of your passkeys whose device gave no serial, by its credential id.",`maxLength`:2048}) `credentialId`?: string;
    @js(#{`description`:"`claim`: the serial printed on the token. `recover-key` and `attach-key`: the escrowed certificate's serial, hex.",`maxLength`:64}) `serial`?: string;
    @js(#{`description`:"`claim`: a code the token shows now.",`maxLength`:32}) `code`?: string;
    @js(#{`description`:"`enrol-piv`: piv-auth, piv-sign, piv-key-management or piv-card-auth.",`maxLength`:64}) `profile`?: string;
    @js(#{`description`:"`enrol-piv`: the PKCS#10 certificate request, PEM.",`maxLength`:32768}) `csr`?: string;
    @js(#{`description`:"`enrol-piv`: the slot's attestation certificate, PEM (ykman piv keys attest).",`maxLength`:32768}) `attestationCertificate`?: string;
    @js(#{`description`:"`enrol-piv`: the f9 attestation certificate, PEM (ykman piv certificates export f9), and any intermediate after it.",`maxLength`:32768}) `attestationIssuer`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`: boolean;
    `message`: string;
    `view`: HardwareTokensPortalView
  } | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: HardwareTokensPortalView
  },
  `responses/404/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: HardwareTokensPortalView
  },
  `responses/409/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: HardwareTokensPortalView
  },
  `responses/503/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: HardwareTokensPortalView
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/tokens/certificate",
  "get",
  #{
    `operationId`:"getPivCertificate",
    `tags`:#["Devices"],
    `summary`:"The details of one of your PIV certificates",
    `description`:"The certificate details view the console draws (every field of the certificate, decoded, and the chain built over this realm's certificate authorities), for the PIV certificate on your own entry whose serial is `serial`. Nobody else's certificate is described.\n\nThe door of the PIV tab's certificate links on `GET /portal/tokens-and-keys` (#2302).",
    `parameters`:#[
      #{
        `name`:"serial",
        `in`:"query",
        `required`:true,
        `schema`:null,
        `example`:"602f8306692a853b64ffeaf6658ffb5d"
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No PIV certificate on your entry has that serial.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The certificate could not be described.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person"
  })
op `getPivCertificate`(@js(#{`pattern`:"^[0-9a-fA-F:]{1,128}$"}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: PivCertificateDetails,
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
  }) `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

// #1955 P3: SSH user certificates are Account API operations, not a portal
// page. The caller's token subject owns every issued serial.
@hoisted model SshUserCertificateAnswer {
  `ok`: boolean;
  `certificate`: string;
  `serialHex`: string;
  `validAfter`: integer;
  `validBefore`: integer;
  `hardwareBound`: boolean;
  @js(#{`description`:"The ML-DSA certificate issued beside the classical one (pki.sshUserCaPqcAlongsideClassical), in authorized-key format under ssh-mldsa-65; absent when none was."}) `pqcCertificate`?: string;
  @js(#{`description`:"Its serial, lower-case hex; revoked by `revokeSshCertificate` like the classical one's."}) `pqcSerialHex`?: string
}

@hoisted model SshUserCertificateRow {
  @js(#{`description`:"The serial, lower-case hex: what `revokeSshCertificate` names."}) `serialHex`: string;
  @js(#{`description`:"The certified key's OpenSSH type, `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` for example."}) `keyType`: string;
  @js(#{`description`:"The certified key's SHA256 fingerprint, as `ssh-keygen -l` prints it."}) `keyFingerprint`: string;
  `principals`: string[];
  `issuedAt`: string;
  `notAfter`: string;
  @js(#{`description`:"Whether verified hardware evidence covered the key."}) `hardwareBound`: boolean;
  @js(#{`description`:"`classical`, or `ssh-mldsa-65` for a certificate the ML-DSA authority signed."}) `authority`: string;
  `revoked`: boolean;
  @js(#{`description`:"When it was revoked; empty for one that was not."}) `revokedAt`: string
}

@endpoint("/account-api/ssh/certificates",
  "get",
  #{
    `operationId`:"listSshCertificates",
    `tags`:#[ "SSH" ],
    `summary`:"Lists the caller's SSH user certificates",
    `description`:"One page of the OpenSSH user certificates issued to the caller's token subject that have not expired, newest first, twenty a page (`sshPage`, `paging`), revoked ones included and marked, and the two lifetimes this realm issues (`lifetimes`). Never a key.",
    `parameters`:#[
      #{
        `name`:"sshPage",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `certificates`, newest first. Clamped to the last.",
        `example`:1
      }
    ],
    `responses`:#{
      `200`:#{
        `description`:"The certificates.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No valid DPoP-bound account access token.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token carries neither `account:manage` nor `ssh:certificate`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The certificates could not be read.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]},#{`portal`:#["ssh:certificate"]}],
    `x-access`:"person"
  })
op `listSshCertificates`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  `responses/200/content/application~1json/schema`: {
    `certificates`: (SshUserCertificateRow)[];
    @js(#{`description`:"Which page of `certificates` this is."}) `paging`: WithPagePagesPerEtc4;
    @js(#{`description`:"The longest lifetimes, in seconds, without and with hardware evidence (pki.sshSoftwareLifetimeSeconds, pki.sshHardwareLifetimeSeconds)."}) `lifetimes`: { `softwareSeconds`: integer; `hardwareSeconds`: integer }
  },
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/ssh/certificates",
  "post",
  #{
    `operationId`:"issueSshCertificate",
    `tags`:#[ "SSH" ],
    `summary`:"Issues an SSH user certificate",
    `description`:"Certifies one authorized public key for principals belonging to the caller — their uid, and the groups of theirs the realm offers as principals (pki.sshGroupPrincipals, none by default) — with a separate authorization decision for every principal. A security key's attestation is verified, with the challenge ssh-keygen was given, by the WebAuthn attestation verifier before it can produce a hardware-bound certificate; an `sk-` key without one is issued the shorter lifetime. The certificate carries the realm's extensions (pki.sshUserCertificateExtensions). The caller may revoke only certificates issued to their own token subject.",
    `parameters`:#[ ],
    `responses`:#{
      `200`:#{
        `description`:"The OpenSSH user certificate, in authorized-key format.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate or the key could not be issued.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No valid DPoP-bound account access token.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"A requested principal or hardware evidence was refused.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"The caller exceeded the certificate issuance rate limit, or already holds pki.personSshCertificateMax unexpired SSH certificates (#2321).",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The SSH user CA is not available.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]},#{`portal`:#["ssh:certificate"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/ssh",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`publicKey`:"ssh-ed25519 invalid",`principals`:#["alice"]}}}}
  })
op `issueSshCertificate`(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"One OpenSSH public key line; certificate keys and authorized-key options are not accepted.",`maxLength`:8192}) `publicKey`: string;
    @js(#{`description`:"The requested principals. Each must be the caller's uid or a group of theirs that pki.sshGroupPrincipals names; a group named like a person's uid or a system account is refused.",`maxItems`:32}) `principals`: string[];
    @js(#{`description`:"Certificate lifetime in seconds. Defaults to pki.sshSoftwareLifetimeSeconds (300); at most that for ordinary keys, and pki.sshHardwareLifetimeSeconds (3600) with verified hardware evidence.",`minimum`:60,`maximum`:3600}) `lifetimeS`?: integer;
    @js(#{`description`:"Base64 of the OpenSSH security-key attestation file (`ssh-keygen -O write-attestation=`), for an `sk-*` key; without it the key is issued the shorter lifetime.",`maxLength`:87384}) `attestation`?: string;
    @js(#{`description`:"Base64 of the challenge ssh-keygen was given (`-O challenge=`), which the attestation signed; required with `attestation`.",`maxLength`:2048}) `attestationChallenge`?: string
  },
  `responses/200/content/application~1json/schema`: SshUserCertificateAnswer | AccountStepUpAnswer,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/ssh/certificates/revoke",
  "post",
  #{
    `operationId`:"revokeSshCertificate",
    `tags`:#[ "SSH" ],
    `summary`:"Revokes an SSH user certificate",
    `description`:"Revokes a certificate issued to the caller's token subject and updates the realm's OpenSSH KRL. A certificate belonging to another subject is not disclosed.",
    `parameters`:#[ ],
    `responses`:#{
      `200`:#{
        `description`:"The certificate was revoked.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The serial is invalid.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No valid DPoP-bound account access token.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The revocation was refused.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No certificate with this serial belongs to the caller.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The SSH user CA is not available.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]},#{`portal`:#["ssh:certificate"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/ssh/revoke",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`serialHex`:"ffffffffffffffff"}}}}
  })
op `revokeSshCertificate`(
  `requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The serial from a certificate previously issued to this caller, in hexadecimal.",`maxLength`:16}) `serialHex`: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`: boolean;
    `revoked`: boolean
  } | AccountStepUpAnswer,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{`description`:"A refusal or a failure, in English. No error code is ever in it."})
    `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

// #1955 P6: THE PERSON'S OpenPGP KEY AND MAIL ENCRYPTION (`portal/account_openpgp.ts`).
@hoisted model OpenPgpPortalView {
  @js(#{`description`:"The address on the caller's entry, which a key's user id must carry."}) `mail`: string;
  @js(#{`description`:"The registered key, or null."}) `key`: OpenPgpKeyView | null;
  @js(#{`description`:"The outstanding registration challenge, or null."}) `challenge`: OpenPgpChallengeView | null;
  `wkd`: OpenPgpWkdView;
  `mailEncryption`: OpenPgpMailView;
  @js(#{`description`:"The outstanding ML-KEM S/MIME proof-of-possession challenge (#2220), or null."}) `smimeKemChallenge`: OpenPgpKemChallengeView | null;
  @js(#{`description`:"In the answer of `smime-kem-issue` only: the certificate just issued, drawn once."}) `smimeKemIssued`?: OpenPgpKemIssuedView
}

// #2220: AN ML-KEM S/MIME CERTIFICATE THIS REALM ISSUES, on a proof of
// possession (RFC 9810 section 5.2.8.3.3's challenge-response protocol;
// `KEMKPOPChallengeResp` in its section 5.2.8.4).
@js(#{`description`:"An ML-KEM S/MIME proof-of-possession challenge (#2220): the ciphertext this service encapsulated to your ML-KEM key, which only its private key decapsulates."}) @hoisted model OpenPgpKemChallengeView {
  @js(#{`description`:"`ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024`."}) `algorithm`: string;
  @js(#{`description`:"The ML-KEM ciphertext, base64."}) `cipherText`: string;
  @js(#{`description`:"When it lapses, ISO 8601."}) `expiresAt`: string
}

@js(#{`description`:"The ML-KEM S/MIME certificate just issued (#2220), now your S/MIME certificate."}) @hoisted model OpenPgpKemIssuedView {
  @js(#{`description`:"The certificate, PEM."}) `certificate`: string;
  @js(#{`description`:"The certificate and the chain above it, PEM, leaf first; the Root excluded."}) `chain`: (string)[];
  `serial`: string;
  `algorithm`: string
}

@endpoint("/account-api/openpgp",
  "get",
  #{
    `operationId`:"getOpenPgp",
    `tags`:#["Devices"],
    `summary`:"Your OpenPGP key and mail encryption",
    `description`:"Your registered OpenPGP public key, the registration challenge you were issued, whether your key is published in the Web Key Directory, your S/MIME certificate and how mail to you is encrypted.\n\nThe door of the portal's `GET /portal/openpgp`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/openpgp"
  })
op `getOpenPgp`(`responses/200/content/application~1json/schema`: OpenPgpPortalView,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/openpgp/certificate",
  "get",
  #{
    `operationId`:"getSmimeCertificate",
    `tags`:#["Devices"],
    `summary`:"The details of your S/MIME certificate",
    `description`:"The certificate details view the console draws (every field of the certificate, decoded, and the chain built over this realm's certificate authorities), for the S/MIME certificate on your own entry that can receive mail now. Nobody else's certificate is described.\n\nThe door of the S/MIME certificate link on the OpenPGP tab of `GET /portal/tokens-and-keys`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"Your entry has no S/MIME certificate that can receive mail now.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The certificate could not be described.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person"
  })
op `getSmimeCertificate`(`responses/200/content/application~1json/schema`: PivCertificateDetails,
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
  }) `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;


@js(#{`description`:"What to do."}) @hoisted union post_account_api_openpgp_b_application_json_action {
    "challenge",
    "register",
    "attest",
    "remove",
    "publish",
    "withdraw",
    "mail-encryption",
    "smime",
    "smime-kem-challenge",
    "smime-kem-issue"
  }

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/openpgp",
  "post",
  #{
    `operationId`:"actOnOpenPgp",
    `tags`:#["Devices"],
    `summary`:"Registers, removes or publishes your OpenPGP key, or sets your mail encryption",
    `description`:"`challenge` issues a registration challenge (one at a time, for `openpgp.challengeLifetimeS`). `register` takes `publicKey` (one armored public key) and `signed` (the challenge signed with `gpg --clearsign`; on a YubiKey OpenPGP card the card signs): the key must be neither revoked nor expired, use an algorithm `openpgp.algorithms` names (including an RFC 9980 composite), carry a valid user id with your entry's address, and have signed exactly the challenge since it was issued. `openpgp.pqcOnly` narrows a new registration to a post-quantum composite. With `attestation`, the device that generated the key is recorded with it, and reporting that device lost removes the key; an attestation that does not verify refuses the registration, and `openpgp.requireAttestation` refuses a key without one. `attest` takes `attestation` for the key registered now. `remove` removes it. `publish` and `withdraw` set whether the Web Key Directory answers it. `mail-encryption` takes `choice` (`none`, `openpgp`, `smime`). `smime` takes `certificate` (a PEM certificate naming your address; empty removes it). `smime-kem-challenge` takes `publicKey`, an ML-KEM public key (RFC 9935; the PEM `openssl pkey -pubout` writes), and answers in the view's `smimeKemChallenge` a ciphertext encapsulated to it (#2220). `smime-kem-issue` takes `secret`, the 32-octet shared secret `openssl pkeyutl -decap` recovers from it with the private key, hex or base64: on a match the realm's EST Issuing CA issues an ML-KEM S/MIME certificate naming your address (the `email` profile, `keyEncipherment` only), it becomes your S/MIME certificate, and the answer's `view.smimeKemIssued` carries it with its chain. The challenge is spent whatever the answer. It asks for a recent sign-in. A refusal carries the page's `view`.\n\nThe door of the portal's `POST /portal/openpgp`.",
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
      `404`:#{
        `description`:"There is no entry for you in this realm.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The act verified but could not be written, or threw.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/openpgp",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"challenge"}}}}
  })
op `actOnOpenPgp`(`requestBody/content/application~1json/schema`: {
    `action`: post_account_api_openpgp_b_application_json_action;
    @js(#{`description`:"`register`: the armored OpenPGP public key. `smime-kem-challenge`: the ML-KEM public key, PEM.",`maxLength`:65536}) `publicKey`?: string;
    @js(#{`description`:"`register`: the challenge signed with `gpg --clearsign`.",`maxLength`:16384}) `signed`?: string;
    @js(#{`description`:"`register`, optional, and `attest`: a YubiKey's attestation of the key (#3148), as PEM: the certificate `ykman openpgp keys attest` writes for each key of it, and the device's own (`ykman openpgp certificates export att`).",`maxLength`:32768}) `attestation`?: string;
    @js(#{`description`:"`mail-encryption`: `none`, `openpgp` or `smime`.",`maxLength`:16}) `choice`?: string;
    @js(#{`description`:"`smime`: a PEM or base64 DER certificate; empty removes it.",`maxLength`:16384}) `certificate`?: string;
    @js(#{`description`:"`smime-kem-issue`: the shared secret decapsulated from the challenge, hex or base64.",`maxLength`:256}) `secret`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`: boolean;
    `message`: string;
    `view`: OpenPgpPortalView
  } | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: OpenPgpPortalView
  },
  `responses/404/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: OpenPgpPortalView
  },
  `responses/500/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: OpenPgpPortalView
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;


@endpoint("/account-api/devices/challenge",
  "post",
  #{
    `operationId`:"deviceChallenge",
    `tags`:#["Devices"],
    `summary`:"A key-proof challenge, for a device app",
    `description`:"Issues a challenge bound to the sign-on session this token was issued on: `{ ok, challenge, audience, typ, expires_at, proof_endpoint }`. The device signs a JWS of type `typ` over `{ nonce: challenge, aud: audience, iat }` with the key it registers, and posts it to `proof_endpoint`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`purpose`:"key"}}}}
  })
op `deviceChallenge`(`requestBody/content/application~1json/schema`: {
    @js(#{`description`:"What the challenge is for; `key`, the only one."}) `purpose`?: "key"
  },
  `responses/200/content/application~1json/schema`: {
    `stepUp`?: WithAcrValuesPromptMaxAge;
    `ok`?: boolean;
    `challenge`?: string;
    `audience`?: string;
    `typ`?: string;
    `expires_at`?: Shape;
    `proof_endpoint`?: string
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/devices/proof",
  "post",
  #{
    `operationId`:"deviceProof",
    `tags`:#["Devices"],
    `summary`:"A device app's key proof",
    `description`:"Answers a challenge with a key proof or an Apple App Attest object, registering the device (or adding the key to `device_id`). Answers 201 `{ ok, device, key }`.",
    `parameters`:#[

    ],
    `responses`:#{
      `200`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `201`:#{
        `description`:"The device is registered: `{ ok, device, key }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `401`:#{
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`challenge`:"no-such-id",`proof`:"not-a-proof"}}}}
  })
op `deviceProof`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `minLength`:1,
      `maxLength`:128,
      `description`:"The challenge `devices/challenge` issued."
    }) `challenge`: string;
    @js(#{`description`:"The device-key-proof+jwt JWS.",`maxLength`:65536}) `proof`?: string;
    @js(#{`description`:"Or an Apple App Attest key and object.",`$open`:true}) `app_attest`?: {
      @js(#{`maxLength`:128}) `key_id`: string;
      @js(#{`maxLength`:65536}) `attestation`: string
    };
    @js(#{
      `description`:"An existing device of yours to add the key to.",
      `maxLength`:64
    }) `device_id`?: string;
    @js(#{`maxLength`:128}) `label`?: string;
    @js(#{`maxLength`:128}) `key_label`?: string;
    @js(#{`maxLength`:32}) `platform`?: string;
    @js(#{`maxLength`:128}) `model`?: string;
    @js(#{`maxLength`:128}) `os`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `stepUp`?: WithAcrValuesPromptMaxAge;
    `ok`?: boolean;
    `device`?: NullableObject24;
    `key`?: NullableObject25
  },
  `responses/201/content/application~1json/schema`: WithOkDeviceKey,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@js(#{
    `items`:#{
      `type`:"object",
      `additionalProperties`:false,
      `properties`:#{`name`:#{`type`:"string"},`value`:#{`type`:"string"}}
    },
    `$types`:#["array","null"]
  }) @hoisted model get_account_api_ciba_r200_application_json_requests_i_requestContext_h530 {}

@endpoint("/account-api/ciba",
  "get",
  #{
    `operationId`:"getSignInRequests",
    `tags`:#["Sign-in requests"],
    `summary`:"The sign-in requests waiting for you, and your user code",
    `description`:"The CIBA requests a client made to sign you in elsewhere (each with its binding message, scopes, requested acr values and expiry), whether you have a CIBA user code, and the GNAP grants waiting for you as their owner — each right with `field` (the checkbox value) and `limitsHtml` (its limit controls). With `stepup` or `gnapstepup` the answer is only `stepUp`: sign in again with `acrValues`, `prompt=login`.\n\nThe door of the portal's `GET /portal/ciba`.",
    `parameters`:#[
      #{
        `name`:"stepup",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A CIBA request id: answered `stepUp`, the sign-in again its acr values need.",
        `example`:"no-such-id"
      },
      #{
        `name`:"gnapstepup",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"A waiting GNAP request id: answered `stepUp`, the sign-in again its rights need."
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/ciba"
  })
op `getSignInRequests`(@js(#{`maxLength`:256}) `parameters/0/schema`: string,
  @js(#{`maxLength`:256}) `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: {
    `enabled`?: boolean;
    `requests`?: ({
      `id`?: string;
      `clientName`?: NullableString;
      `bindingMessage`?: string;
      `requestContext`?: get_account_api_ciba_r200_application_json_requests_i_requestContext_h530;
      `scope`?: NullableString;
      `acrValues`?: (string)[];
      `expiresAt`?: Shape
    })[];
    `hasCode`?: boolean;
    `gnap`?: ({
      `id`?: string;
      `display`?: NullableString;
      `client`?: NullableString;
      `declared`?: boolean;
      `requestedBy`?: string;
      `acr`?: (string)[];
      `subject`?: boolean;
      `expiresAt`?: Shape;
      `rights`?: ({
        `field`?: string;
        `bearer`?: boolean;
        `limitsHtml`?: string;
        `reference`?: string;
        `type`?: string;
        `parts`?: string
      })[];
      `shown`?: string
    })[];
    `stepUp`?: WithAcrValuesPromptMaxAge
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@js(#{`description`:"The GNAP rights ticked.",`$comb`:"oneOf"}) @hoisted union post_account_api_ciba_b_application_json_right_h536 {StringMin1Max4096Matchingfb79a8, (StringMin1Max4096Matchingfb79a8)[]}

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/ciba",
  "post",
  #{
    `operationId`:"answerSignInRequest",
    `tags`:#["Sign-in requests"],
    `summary`:"Sets your user code, or answers a request",
    `description`:"A JSON body: `action` — `set-code` (with `code`), `clear-code`, `approve` / `deny` (with the CIBA request's `id`), or `gnap-approve` / `gnap-deny` (with the GNAP request's `id`, its `shown` value, the ticked `right` values, `subject: \"yes\"`, and any `lim_t<k>r<r>_<member>` limit controls lowered). An approval stronger than the sign-on session proved is refused 403 with `stepUp`.\n\nThe door of the portal's `POST /portal/ciba`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"Whether the request had already been answered could not be asked of the store every node shares, so nothing was recorded. Try again after `Retry-After`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/ciba",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"deny",`id`:"no-such-id"}}}}
  })
op `answerSignInRequest`(@js(#{
    `patternProperties`:#{
      `^lim_t[0-9]+r[0-9]+_[A-Za-z]+$`:#{`description`:"A limit control lowered on one right."}
    },
    `$open`:true
  }) `requestBody/content/application~1json/schema`: {
    `action`: "set-code" | "clear-code" | "approve" | "deny" | "gnap-approve" | "gnap-deny";
    @js(#{`description`:"The request's id.",`maxLength`:256}) `id`?: string;
    @js(#{`description`:"Your user code.",`maxLength`:64}) `code`?: string;
    `right`?: post_account_api_ciba_b_application_json_right_h536;
    @js(#{`description`:"Release your identity (GNAP)."}) `subject`?: EmptyText | "yes";
    @js(#{`description`:"The GNAP request's `shown` value, from the view; `gnap-approve` needs it.",`maxLength`:64}) `shown`?: string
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
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/access-requests",
  "get",
  #{
    `operationId`:"getAccessRequests",
    `tags`:#["Access requests"],
    `summary`:"The AuthZEN access requests waiting for you, and the approvals you can revoke",
    `description`:"The pending access requests (#1180) whose denying policy named you an approver — its approver role, its approver group, or the application's owners — and that the access-control policy lets you decide: each with who it is about, what it asks to do to what, through which PEP and application, and until when it waits. `granted` is the live approvals you gave that you may still revoke (#1203). `enabled` is false where the realm has the profile off.\n\nThe door of the portal's `GET /portal/access-requests`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/access-requests"
  })
op `getAccessRequests`(`responses/200/content/application~1json/schema`: WithEnabledRows,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/access-requests",
  "post",
  #{
    `operationId`:"decideAccessRequest",
    `tags`:#["Access requests"],
    `summary`:"Approves, denies or revokes an AuthZEN access request",
    `description`:"Decides one request as you, after the access-control policy said you may (action approve-access-request on resource authzen-access-request for an approval or a denial, revoke-access-request for a revocation). An approval is handed to the PEP to carry on its next evaluation, which the realm's policy decides afresh. A denial ends the request. A revocation withdraws an approval you gave: the task stays approved, a later evaluation that carries it is not approved, and the requester is mailed when the channel can address them (#1203). Refused when you may not decide, your own request included where the policy forbids self-approval, when a request is no longer pending, when there is no live approval to revoke, and when the approval is one somebody else gave.\n\nThe door of the portal's `POST /portal/access-requests`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/access-requests",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`request`:"no-such-id",`action`:"deny"}}}}
  })
op `decideAccessRequest`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `minLength`:1,
      `maxLength`:128,
      `pattern`:"^[A-Za-z0-9_-]+$",
      `description`:"The access request, from the list."
    }) `request`: string;
    @js(#{`description`:"approve, deny or revoke."}) `action`: "approve" | "deny" | "revoke"
  },
  `responses/200/content/application~1json/schema`: WithStepUpOkMessageEtc4,
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithEnabledRows
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/access-request",
  "get",
  #{
    `operationId`:"getAccessRequestForm",
    `tags`:#["Request access"],
    `summary`:"An AuthZEN requestable denial's hosted form, a request's ticket, or your own requests",
    `description`:"The hosted form of the AuthZEN Access Request and Approval Profile (section 16, #1204). With `evaluation_id`, the requestable denial a PEP was given, when you are its subject: what it asks, for which application, until when it can be made, and whether emergency access is allowed (`mode: denial`); or the request already made from it (`mode: task`). With `request`, that request's status, when you are its subject (`mode: task`): the Task Handle's `links.ticket`. With neither, the requests about you (`mode: mine`). Never who may approve. `enabled` is false where the realm has `authzen.accessRequestForm` off.\n\nThe door of the portal's `GET /portal/access-request`.",
    `parameters`:#[
      #{
        `name`:"evaluation_id",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The requestable denial's `evaluation_id`, from its `form_url`.",
        `example`:"eval_EXAMPLE"
      },
      #{
        `name`:"request",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"An access request's id, from its `links.ticket`.",
        `example`:"arq_EXAMPLE"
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such denial or request about you.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The denial's window has passed.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/access-request"
  })
op `getAccessRequestForm`(@js(#{`maxLength`:128,`pattern`:"^[A-Za-z0-9_-]*$"}) `parameters/0/schema`: string,
  @js(#{`maxLength`:128,`pattern`:"^[A-Za-z0-9_-]*$"}) `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: AccessRequestFormView,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  `responses/410/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/access-request",
  "post",
  #{
    `operationId`:"submitAccessRequestForm",
    `tags`:#["Request access"],
    `summary`:"Makes the access request a requestable denial allows, as its subject",
    `description`:"Submits the denial's access request on the hosted form (#1204), when you are the denial's subject and its window is open. The request is the same one the PEP that was denied would make, for that PEP: it reads it, and gets it back when it submits the same denial. `business_justification` goes to the approvers; `duration` asks for an approval that lasts that many seconds at most; `emergency` asks for emergency access where the policy allows it, and needs a justification. Refused when the form is off, when the denial is not one this realm recorded or not about you, when its window has passed, and when the request was already made.\n\nThe door of the portal's `POST /portal/access-request`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person, or the hosted form is off.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No such denial or request about you.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The access request was already made.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"The realm holds as many pending access requests as it may.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `410`:#{
        `description`:"The denial's window has passed.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/access-request",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`evaluation_id`:"eval_EXAMPLE",`business_justification`:"Preparing the quarterly report."}}}}
  })
op `submitAccessRequestForm`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `minLength`:1,
      `maxLength`:128,
      `pattern`:"^[A-Za-z0-9_-]+$",
      `description`:"The requestable denial's `evaluation_id`."
    }) `evaluation_id`: string;
    @js(#{
      `maxLength`:1024,
      `description`:"Why you need the access, for the approvers."
    }) `business_justification`?: string;
    @js(#{
      `maxLength`:12,
      `pattern`:"^[0-9]*$",
      `description`:"The longest the approval should last, in seconds; empty for as long as the policy allows."
    }) `duration`?: string;
    @js(#{`description`:"`true` asks for emergency access, where the policy allows it."}) `emergency`?: "true" | "false";
    @js(#{
      `maxLength`:128,
      `description`:"One of the entitlements the denial's catalog lists, when it lists any (#1204)."
    }) `entitlement`?: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  `responses/410/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorAccessRequestFormView,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

/** `/portal/access-request`'s view (#1204). */
@hoisted model AccessRequestFormView {
  `enabled`: boolean;
  @js(#{`description`:"`denial`: the form; `task`: a request already made, or the ticket; `mine`: the requests about you; `none`: nothing to show."}) `mode`: "denial" | "task" | "mine" | "none";
  `request`?: AccessRequestFormRequest;
  `task`?: AccessRequestFormTask;
  `mine`?: (AccessRequestFormTask)[]
}

/** The denial the form is for: what it asks, never who approves. */
@hoisted model AccessRequestFormRequest {
  `evaluationId`: string;
  @js(#{ `x-free-form`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define.", `description`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define." }) `subject`: unknown;
  @js(#{ `x-free-form`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define.", `description`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define." }) `action`: unknown;
  @js(#{ `x-free-form`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define.", `description`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define." }) `resource`: unknown;
  `application`: string;
  @js(#{`description`:"Until when it can be made, epoch seconds."}) `expiresAt`: numeric;
  `emergency`: boolean;
  @js(#{`description`:"The longest an approval lasts, in seconds."}) `maxApprovalS`: numeric;
  @js(#{`description`:"The entitlements the denial's catalog lists (#1204), one of which the request must choose; empty when it lists none or the catalogs are off."}) `entitlements`?: ({ `value`: string; `label`: string })[];
  `display`?: { `title`?: string; `description`?: string }
}

/** A request about you: its status and what it asks. */
@hoisted model AccessRequestFormTask {
  `id`: string;
  `status`: "pending" | "approved" | "denied" | "expired" | "cancelled" | "failed";
  @js(#{`description`:"`form`: made here; `pep`: made by the application."}) `origin`: "form" | "pep";
  @js(#{ `x-free-form`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define.", `description`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define." }) `subject`: unknown;
  @js(#{ `x-free-form`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define.", `description`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define." }) `action`: unknown;
  @js(#{ `x-free-form`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define.", `description`:"An AuthZEN Authorization API 1.0 member as the PEP sent it: its `properties` are the caller's to define." }) `resource`: unknown;
  `application`: string;
  `createdAt`: numeric;
  `expiresAt`: numeric;
  `approvedUntil`?: numeric;
  @js(#{`description`:"The entitlement the request chose from the denial's catalog (#1204)."}) `entitlement`?: string;
  @js(#{`description`:"Its item of the dependent catalog, scoped by the entitlement (#2022, the CATALOG companion's scope_params)."}) `entitlementScope`?: string
}

/** A refusal that draws the page. */
@hoisted model WithOkErrorsErrorAccessRequestFormView { `ok`: boolean; `errors`: (string)[]; `error`?: string; `view`?: AccessRequestFormView }


@endpoint("/account-api/device",
  "get",
  #{
    `operationId`:"getDeviceRequest",
    `tags`:#["Sign in a device"],
    `summary`:"The device request a user code brings up",
    `description`:"RFC 8628 section 3.3. With no `user_code`, only whether the flow is on. With one, the waiting request — the client and the scopes — so that you see what you would approve before approving it (section 5.4). Five codes that match nothing lock the sign-on session out for ten minutes (section 5.1).\n\nThe door of the portal's `GET /portal/device`.",
    `parameters`:#[
      #{
        `name`:"user_code",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The code the device shows; brings up its request.",
        `example`:"NOSUCHCODE"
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `404`:#{
        `description`:"No device is waiting with that code.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many codes that matched nothing.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/device"
  })
op `getDeviceRequest`(@js(#{`maxLength`:32}) `parameters/0/schema`: string,
  `responses/200/content/application~1json/schema`: WithEnabledTypedRecord,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc42,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc42,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/device",
  "post",
  #{
    `operationId`:"answerDeviceRequest",
    `tags`:#["Sign in a device"],
    `summary`:"Approves or denies a device sign-in",
    `description`:"An approval issues the device tokens for you, on the sign-on session this token was issued on, which ends them when it ends.\n\nThe door of the portal's `POST /portal/device`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many codes that matched nothing.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `503`:#{
        `description`:"Whether the request had already been answered could not be asked of the store every node shares, so nothing was recorded. Try again after `Retry-After`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/device",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"deny",`user_code`:"NOSUCHCODE"}}}}
  })
op `answerDeviceRequest`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"`approve` signs you in on the device; `deny` refuses it."
    }) `action`: "approve" | "deny";
    @js(#{
      `minLength`:1,
      `maxLength`:32,
      `description`:"The code the device shows."
    }) `user_code`: string
  },
  `responses/200/content/application~1json/schema`: WithOkMessageGo,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc42,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc42,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc42,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/claim-sources",
  "get",
  #{
    `operationId`:"getClaimSources",
    `tags`:#["Claim sources"],
    `summary`:"The Claims Providers you can link, and your links",
    `description`:"`providers`: one page (`paging`, moved by `page`) of the Claims Providers this realm registered — each one's id, name, issuer, the claims it supplies and whether they are aggregated or distributed — with your `link` (when, and whether it has gone `stale`) or null. `linked` counts your links over every page. `done` and `problem`, which the provider's callback sends back, come back as `notice` and `problem`.\n\nThe door of the portal's `GET /portal/claim-sources`.",
    `parameters`:#[
      #{
        `name`:"page",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Which page of `providers`. Clamped to the last."
      },
      #{
        `name`:"done",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"What a finished link said, from the callback.",
        `example`:"example"
      },
      #{
        `name`:"problem",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Why a link could not be finished, from the callback."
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/claim-sources"
  })
op `getClaimSources`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"integer",`minimum`:1,`maximum`:100000}]}}) `parameters/0/schema`: unknown,
  @js(#{`maxLength`:200}) `parameters/1/schema`: string,
  @js(#{`maxLength`:400}) `parameters/2/schema`: string,
  `responses/200/content/application~1json/schema`: WithProvidersPagingLinkedEtc5,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/claim-sources",
  "post",
  #{
    `operationId`:"linkClaimSource",
    `tags`:#["Claim sources"],
    `summary`:"Links or unlinks a Claims Provider",
    `description`:"`link` answers `location`, the provider's authorization endpoint (code flow with PKCE): send the browser there. With `leaving`, show the leaving notice first. The answer sets the `sts_claim_link` cookie, scoped to /portal/claim-sources/callback, which finishes the link only in the browser holding it, while the sign-on session this token was issued on is live. `unlink` removes the link. `link` needs a sign-in within `account.recentAuthMinutes`, and answers `stepUp` otherwise; `unlink` does not.\n\nThe door of the portal's `POST /portal/claim-sources`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/claim-sources",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"unlink",`id`:"no-such-id"}}}}
  })
op `linkClaimSource`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"`link` starts the provider's sign-in; `unlink` removes the link."
    }) `action`: "link" | "unlink";
    @js(#{`maxLength`:64,`description`:"The Claims Provider's id."}) `id`: string
  },
  `responses/200/content/application~1json/schema`: {`stepUp`?: WithAcrValuesPromptMaxAge; `ok`?: boolean; `message`?: string; `go`?: string; `location`?: string; @js(#{`description`:"Present and true when the address is outside this service and the realm asks before a protocol hop leaves it (security.protocolLeavingNotice, ASVS 5.0.0 3.7.3): show the leaving notice, and go only on Continue."}) `leaving`?: boolean},
  `responses/400/content/application~1json/schema`: {
    `ok`: boolean;
    `errors`: (string)[];
    `error`?: string;
    `view`?: WithProvidersPagingLinkedEtc5
  },
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@endpoint("/account-api/connected-accounts",
  "get",
  #{
    `operationId`:"getConnectedAccounts",
    `tags`:#["Connected accounts"],
    `summary`:"The consumer providers you can connect, and yours",
    `description`:"`providers`: every consumer or social provider this realm offers (#565), each one's relationship id, name and provider, and whether your account is `connected` to it. `done` and `problem`, which a provider's return sends back, come back as `notice` and `problem`.\n\nThe door of the portal's `GET /portal/connected-accounts`.",
    `parameters`:#[
      #{
        `name`:"done",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The provider a finished connect connected, from its return.",
        `example`:"example"
      },
      #{
        `name`:"problem",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"Why a connect could not be finished, from its return."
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"GET /portal/connected-accounts"
  })
op `getConnectedAccounts`(@js(#{`maxLength`:200}) `parameters/0/schema`: string,
  @js(#{`maxLength`:400}) `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: WithProvidersConnectedNoticeEtc4,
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
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/connected-accounts",
  "post",
  #{
    `operationId`:"connectAccount",
    `tags`:#["Connected accounts"],
    `summary`:"Connects or disconnects a consumer provider",
    `description`:"`connect` answers `location`, the provider's authorization address: send the browser there. With `leaving`, show the leaving notice first. It needs a sign-on session whose risk is LOW or unscored, and an authentication within federation.connectRecentAuthMinutes — otherwise the answer is `stepUp`, a sign-in again. The answer sets the `sts_fed_link` cookie, which finishes the connect only in the browser holding it. `disconnect` removes your connection and ends the sessions it started; it is refused (409) while the connection is your only way to sign in — no password, passkey or other connection.\n\nThe door of the portal's `POST /portal/connected-accounts`.",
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
        `description`:"No access token, or one that does not verify, has expired, was revoked, outlived its sign-on session, or came without its DPoP proof. `WWW-Authenticate` says which.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The token is for another audience or does not carry `account:manage`, or the access policy refused the person.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `409`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `x-mirrors`:"POST /portal/connected-accounts",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`action`:"disconnect",`id`:"no-such-id"}}}}
  })
op `connectAccount`(`requestBody/content/application~1json/schema`: {
    @js(#{
      `description`:"`connect` starts the provider's sign-in; `disconnect` removes the connection."
    }) `action`: "connect" | "disconnect";
    @js(#{`maxLength`:64,`description`:"The provider relationship's id."}) `id`: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `location`?: string;
    @js(#{`description`:"Present and true when the address is outside this service and the realm asks before a protocol hop leaves it (security.protocolLeavingNotice, ASVS 5.0.0 3.7.3): show the leaving notice, and go only on Continue."}) `leaving`?: boolean;
    `stepUp`?: WithAcrValuesPromptMaxAge
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc410,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc410,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc410,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/activation",
  "get",
  #{
    `operationId`:"getActivation",
    `tags`:#["Activation"],
    `summary`:"Checks an activation link and answers the setup form",
    `description`:"Takes no token: the link's `user` and `token` are the credential. Spends nothing — a link opened by a prefetch or a mail scanner still works. Rate limited. Every failure answers the same sentence. The answer is the first step: the password rules, whether a passkey and an authenticator app are offered, and whether a passkey may be the only way in (`passkeyAlone`, #1135).\n\nThe door of the portal's `GET /portal/activate`.",
    `parameters`:#[
      #{
        `name`:"user",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The username the link names.",
        `example`:"nobody-example"
      },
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
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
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
    `x-access`:"link",
    `x-mirrors`:"GET /portal/activate"
  })
op `getActivation`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:256}]}}) `parameters/0/schema`: unknown,
  `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: WithStepUserTokenEtc22,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc415,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc415,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

  

  

@js(#{`description`:"The link's single-use token."}) @hoisted union post_account_api_activation_b_application_json_token_h587 {
    EmptyText,
    StringMin1Max4096Matchingfb79a8
  }

  

@js(#{`description`:"`setup`: `1` registers a passkey."}) @hoisted union post_account_api_activation_b_application_json_passkey_h589 {
    EmptyText,
    "0" | "1" | "true" | "false" | "on" | "off" | "yes" | "no"
  }

  

@js(#{
    `description`:"Before #1135: `primary` or `mfa` registers a passkey, `none` does not; `passkey` says the same."
  }) @hoisted union post_account_api_activation_b_application_json_key_role_h591 {
    EmptyText,
    "none" | "primary" | "mfa"
  }

  

@js(#{`description`:"`1`: set up an authenticator app too."}) @hoisted union post_account_api_activation_b_application_json_totp_h593 {
    EmptyText,
    "0" | "1" | "true" | "false" | "on" | "off" | "yes" | "no"
  }

  

@js(#{`description`:"Which step this answers."}) @hoisted union post_account_api_activation_b_application_json_step_h595 {
    EmptyText,
    "setup" | "key" | "totp"
  }

  

@js(#{`description`:"`setup`: where the passkey lives."}) @hoisted union post_account_api_activation_b_application_json_kind_h597 {
    EmptyText,
    "passkey" | "security-key"
  }

  

@js(#{
    `description`:"`setup`: `primary` (the default, the person's own user handle) or `pqc` (the second handle), where the realm offers a post-quantum passkey beside a classical one. `classical` is the deprecated name of `primary` (#2444): still accepted, read as `primary`, and never answered."
  }) @hoisted union post_account_api_activation_b_application_json_lane_h599 {
    EmptyText,
    "primary" | "pqc" | "classical"
  }

  

  

@js(#{`description`:"`key`: the pending registration."}) @hoisted union post_account_api_activation_b_application_json_enrolment_id_h602 {
    EmptyText,
    StringMin1Max4096Matchinga5aa8a
  }

@endpoint("/account-api/activation",
  "post",
  #{
    `operationId`:"activate",
    `tags`:#["Activation"],
    `summary`:"Answers one step of an activation",
    `description`:"`setup` sets the password and starts a passkey (the `key` view) or an authenticator app (the `totp` view) where they were chosen; `key` answers the passkey's ceremony; `totp` the app's code. The link is checked again, claimed before anything is set, and spent only by the step that finishes, which answers the `ready` view. Nobody is signed in by it. A passkey carries no role (#1135): `passkey` asks for one, and `key_role` is still accepted, `primary` and `mfa` both asking for one.\n\nThe door of the portal's `POST /portal/activate`.",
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
    `x-access`:"link",
    `x-mirrors`:"POST /portal/activate",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`user`:"nobody-example",`token`:"no-such-token",`password`:"not",`confirm`:"equal"}}}}
  })
op `activate`(`requestBody/content/application~1json/schema`: {
    `user`?: EmptyTextOrStringMin1Max2562;
    `token`?: post_account_api_activation_b_application_json_token_h587;
    @js(#{`description`:"`setup`: the password to set.",`maxLength`:1024}) `password`?: string;
    @js(#{`description`:"`setup`: the password again.",`maxLength`:1024}) `confirm`?: string;
    `passkey`?: post_account_api_activation_b_application_json_passkey_h589;
    `key_role`?: post_account_api_activation_b_application_json_key_role_h591;
    `totp`?: post_account_api_activation_b_application_json_totp_h593;
    `step`?: post_account_api_activation_b_application_json_step_h595;
    @js(#{
      `description`:"`totp`: the code the authenticator app shows.",
      `maxLength`:32
    }) `code`?: string;
    `kind`?: post_account_api_activation_b_application_json_kind_h597;
    `lane`?: post_account_api_activation_b_application_json_lane_h599;
    `enrolment_id`?: post_account_api_activation_b_application_json_enrolment_id_h602;
    @js(#{
      `description`:"`key`: the browser's ceremony result, as JSON.",
      `maxLength`:65536
    }) `credential`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithStepUserTokenEtc22
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc415,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc415,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

@endpoint("/account-api/reset-password",
  "get",
  #{
    `operationId`:"getPasswordReset",
    `tags`:#["Password reset link"],
    `summary`:"Checks a password reset link, and spends nothing",
    `description`:"Takes no token: the link's `user` and `token` are the credential. Answers the form's view — the username, the service's address and the password rules — or one sentence for every way a link can fail (`view.refused`), so nobody learns which usernames have a link outstanding. Rate limited.\n\nThe door of the portal's `GET /portal/reset-password`.",
    `parameters`:#[
      #{
        `name`:"user",
        `in`:"query",
        `required`:false,
        `schema`:null,
        `description`:"The username the link names.",
        `example`:"nobody-example"
      },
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
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `400`:#{
        `description`:"The request did not validate, or was refused: `{ ok: false, errors: [...] }`.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `403`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; `view.refused` says so.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"link",
    `x-mirrors`:"GET /portal/reset-password"
  })
op `getPasswordReset`(@js(#{`$raw`:#{`anyOf`:#[#{`type`:"string",`const`:""},#{`type`:"string",`minLength`:1,`maxLength`:256}]}}) `parameters/0/schema`: unknown,
  `parameters/1/schema`: string,
  `responses/200/content/application~1json/schema`: WithUsernameTokenBaseEtc8,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  

  

  

  

  

@endpoint("/account-api/reset-password",
  "post",
  #{
    `operationId`:"spendPasswordReset",
    `tags`:#["Password reset link"],
    `summary`:"Sets a new password from a reset link, and spends it",
    `description`:"Checks the link again, claims it, screens the password against breached passwords and the password policy, stores it, clears the must-change flag, and spends the link; signs nobody in. CAEP credential-change is sent. A refusal carries the page's `view`; success answers `view.done`.\n\nThe door of the portal's `POST /portal/reset-password`.",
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
      `403`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `429`:#{
        `description`:"Too many attempts; `view.refused` says so.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `500`:#{
        `description`:"The answer.",
        `content`:#{`application/json`:#{`schema`:null}}
      },
      `default`:#{
        `description`:"A refusal or a failure.",
        `content`:#{`application/json`:#{`schema`:null}}
      }
    },
    `security`:#[],
    `x-access`:"link",
    `x-mirrors`:"POST /portal/reset-password",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`user`:"nobody-example",`token`:"no-such-token",`password`:"not",`confirm`:"equal"}}}}
  })
op `spendPasswordReset`(`requestBody/content/application~1json/schema`: {
    `user`?: EmptyTextOrStringMin1Max2562;
    `token`?: EmptyTextOrStringMin1Max4096Matchingfb79a8;
    @js(#{`description`:"The new password.",`maxLength`:1024}) `password`?: string;
    @js(#{`description`:"The new password again.",`maxLength`:1024}) `confirm`?: string
  },
  `responses/200/content/application~1json/schema`: {
    `ok`?: boolean;
    `message`?: string;
    `go`?: string;
    `view`?: WithUsernameTokenBaseEtc8
  },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  `responses/500/content/application~1json/schema`: WithOkErrorsErrorEtc46,
  @js(#{
    `description`:"A refusal or a failure, in English. No error code is ever in it."
  }) `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

// SELF-SERVICE (#1395). The person is the account:manage token's subject.
// A switch that is off is 403. The body never carries an error code.

model SelfServiceMessage {
  `ok`: boolean;
  `message`: string;
}

model SelfServiceLink {
  `relationship`: string;
  `subject`: string;
}

model SelfServiceKey {
  `id`: string;
  `name`: string;
}

model SelfServiceMechanisms {
  `ok`: boolean;
  `password`: boolean;
  `keys`: SelfServiceKey[];
  `totp`: boolean;
  `links`: SelfServiceLink[];
}

model SelfServiceRedirect {
  `ok`: boolean;
  `location`: string;
  `leaving`?: boolean;
}

model SelfServiceExport {
  `ok`: boolean;
  `attributes`: Record<string[]>;
  `status`: string;
  `provenance`: {
    `provisionedBy`: string;
    `origin`: string;
  };
  `consent`: string[];
  `links`: SelfServiceLink[];
}

model SelfServiceSession {
  `id`: string;
  `started`: integer;
  `lastSeen`: integer;
  `current`: boolean;
}

model SelfServiceSessions {
  `ok`: boolean;
  `sessions`: SelfServiceSession[];
}

// The hosted page's view (`GET /account-api/self-service`). Every section
// is present; one its switch leaves off says `offered: false` and carries
// nothing it would have read.
model SelfServiceProvider {
  `id`: string;
  `name`: string;
}

model SelfServiceView {
  `ok`: boolean;
  `enabled`: boolean;
  `profile`: {
    `offered`: boolean;
    `names`: string[];
    `values`: Record<string[]>;
  };
  `mechanisms`: {
    `offered`: boolean;
    `readable`: boolean;
    `password`: boolean;
    `keys`: SelfServiceKey[];
    `totp`: boolean;
  };
  `links`: {
    `offered`: boolean;
    `unlink`: boolean;
    `linked`: SelfServiceLink[];
    `providers`: SelfServiceProvider[];
  };
  `sessions`: {
    `offered`: boolean;
    `readable`: boolean;
    `rows`: SelfServiceSession[];
  };
  `deletion`: {
    `offered`: boolean;
  };
  `exportOffered`: boolean;
  `marketing`: {
    `offered`: boolean;
    `accepted`: boolean;
    `canAccept`: boolean;
  };
}

// A file saved once by the portal, never on a URL.
model SelfServiceFile {
  `name`: string;
  `mime`: string;
  `base64`: string;
}

model SelfServiceDownload {
  `ok`: boolean;
  `message`: string;
  `files`: SelfServiceFile[];
}

// A deletion request: the account is disabled, so the portal signs out.
model SelfServiceDeleted {
  `ok`: boolean;
  `message`: string;
  `signedOut`?: boolean;
}

@endpoint("/account-api/self-service",
  "get",
  #{
    `operationId`: "getSelfService",
    `tags`: #["Self-service"],
    `summary`: "What self-service offers you, for the hosted page",
    `description`: "Which self-service sections this realm's switches offer the signed-in person, and what each draws: the profile attributes they may change with their values, their mechanisms, their linked providers and the providers they may connect, their sessions, and whether deletion, export, a marketing withdrawal and a marketing opt-in are offered (#1395). With the master switch off every section is off and the answer is still 200. Nothing a section that is off would read is read.\n\nThe door of the portal's `GET /portal/self-service`.",
    `responses`: #{
      `200`: #{`description`: "The view, or a step-up when the sign-in is not recent enough.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "The token is for another audience, or the access policy refused the person.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "GET /portal/self-service"
  })
op `getSelfService`(
  `responses/200/content/application~1json/schema`: SelfServiceView | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/profile",
  "post",
  #{
    `operationId`: "postSelfServiceProfile",
    `tags`: #["Self-service"],
    `summary`: "Change your own profile attributes",
    `description`: "Writes only names on the registration allowlist (#1395). A name outside it is refused and nothing is written. The person is the token's subject.",
    `responses`: #{
      `200`: #{`description`: "The profile was updated.", `content`: #{`application/json`: #{`schema`: null}}},
      `400`: #{`description`: "A name was refused or the body was empty.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Profile management is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory did not store the change.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/profile",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`attributes`: #{`givenName`: "Ada"}}}}}
  })
op `postSelfServiceProfile`(
  `requestBody/content/application~1json/schema`: {
    @js(#{
      `additionalProperties`: #{
        `anyOf`: #[
          #{`type`: "string"},
          #{`type`: "array", `items`: #{`type`: "string"}}
        ]
      }
    })
    `attributes`: {};
  },
  `responses/200/content/application~1json/schema`: SelfServiceMessage | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/self-service/mechanisms",
  "get",
  #{
    `operationId`: "getSelfServiceMechanisms",
    `tags`: #["Self-service"],
    `summary`: "Your sign-in mechanisms",
    `description`: "Passwords, passkeys, an authenticator app and federation links, without secrets (#1395).",
    `responses`: #{
      `200`: #{`description`: "The mechanisms.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Authentication management is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory could not be read.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person"
  })
op `getSelfServiceMechanisms`(
  `responses/200/content/application~1json/schema`: SelfServiceMechanisms | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/mechanisms/remove",
  "post",
  #{
    `operationId`: "postSelfServiceMechanismsRemove",
    `tags`: #["Self-service"],
    `summary`: "Remove one of your local mechanisms",
    `description`: "Removes a password, a passkey or an authenticator app (#1395). The last way in is refused.",
    `responses`: #{
      `200`: #{`description`: "The mechanism was removed.", `content`: #{`application/json`: #{`schema`: null}}},
      `400`: #{`description`: "The kind was not named.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Authentication management is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "It was the last way in, or it was not stored.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/mechanisms/remove",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`kind`: "password"}}}}
  })
op `postSelfServiceMechanismsRemove`(
  `requestBody/content/application~1json/schema`: {
    `kind`: string;
    `id`?: string;
  },
  `responses/200/content/application~1json/schema`: SelfServiceMessage | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/links/unlink",
  "post",
  #{
    `operationId`: "postSelfServiceLinksUnlink",
    `tags`: #["Self-service"],
    `summary`: "Disconnect one provider",
    `description`: "Removes a federation link when another way in remains (#1395). Requires authentication management and identity linking.",
    `responses`: #{
      `200`: #{`description`: "The provider was disconnected.", `content`: #{`application/json`: #{`schema`: null}}},
      `400`: #{`description`: "The provider was not named.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Linking or authentication management is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "It was the last way in, or it is not connected.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/links/unlink",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`relationship`: "no-such"}}}}
  })
op `postSelfServiceLinksUnlink`(
  `requestBody/content/application~1json/schema`: {
    `relationship`: string;
    `subject`?: string;
  },
  `responses/200/content/application~1json/schema`: SelfServiceMessage | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/links/start",
  "post",
  #{
    `operationId`: "postSelfServiceLinksStart",
    `tags`: #["Self-service"],
    `summary`: "Start connecting a provider",
    `description`: "Starts an authenticated link (#1395). It asks what connecting a provider on the portal asks: a sign-on session, a session risk scoring does not doubt (MEDIUM or HIGH is refused), and a sign-in within federation.connectRecentAuthMinutes (a step-up answer otherwise). The per-provider limit is applied when the provider answers, because the subject is not known yet.",
    `responses`: #{
      `200`: #{`description`: "Where to send the browser, or a step-up when the sign-in is not recent enough.", `content`: #{`application/json`: #{`schema`: null}}},
      `400`: #{`description`: "The provider or the return address was refused, or the token names no sign-on session.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Identity linking is off, the provider cannot be connected, or risk scoring doubts the session.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/links/start",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`relationship`: "no-such"}}}}
  })
op `postSelfServiceLinksStart`(
  `requestBody/content/application~1json/schema`: {
    `relationship`: string;
    `back`?: string;
  },
  `responses/200/content/application~1json/schema`: SelfServiceRedirect | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/deletion",
  "post",
  #{
    `operationId`: "postSelfServiceDeletion",
    `tags`: #["Self-service"],
    `summary`: "Ask for your account to be deleted",
    `description`: "Disables the account and records the request (#1395). The HTTP request does not delete the entry. Retention does, later. The realm's last Security Administrator who can sign in is refused with 409, and nothing is changed (#3345).",
    `responses`: #{
      `200`: #{`description`: "Deletion was requested.", `content`: #{`application/json`: #{`schema`: null}}},
      `400`: #{`description`: "confirm was not true.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Account deletion is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory did not store the request, or the person is the last Security Administrator who can sign in.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/deletion",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`confirm`: true}}}}
  })
op `postSelfServiceDeletion`(
  `requestBody/content/application~1json/schema`: {
    `confirm`: boolean;
  },
  `responses/200/content/application~1json/schema`: SelfServiceDeleted | AccountStepUpAnswer,
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/marketing/withdraw",
  "post",
  #{
    `operationId`: "postSelfServiceMarketingWithdraw",
    `tags`: #["Self-service"],
    `summary`: "Withdraw marketing consent",
    `description`: "Appends a marketing-withdrawn line (#1395). It does not delete the earlier acceptance. Allowed when the master is on. Under the person's registration lock: withdrawing what is already withdrawn appends nothing and answers the same success; a lock that cannot be taken is 409.",
    `responses`: #{
      `200`: #{`description`: "The withdrawal was recorded.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Self-service is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory did not store the line, or another change to the account held its lock.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/marketing/withdraw",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`version`: "2026-01"}}}}
  })
op `postSelfServiceMarketingWithdraw`(
  `requestBody/content/application~1json/schema`: {
    `version`?: string;
  },
  `responses/200/content/application~1json/schema`: SelfServiceMessage | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/marketing/accept",
  "post",
  #{
    `operationId`: "postSelfServiceMarketingAccept",
    `tags`: #["Self-service"],
    `summary`: "Give marketing consent",
    `description`: "Appends a marketing line naming `version` (`1` where none is named), the opt-in a person who did not accept at registration, or withdrew since, gives later (#1395). It does not delete an earlier withdrawal. Allowed while the master switch and `selfService.marketingConsent` are on. Under the person's registration lock: accepting what is already accepted appends nothing and answers the same success, so two tabs at once write one line; a lock that cannot be taken is 409.",
    `responses`: #{
      `200`: #{`description`: "The consent was recorded.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Self-service or marketing consent is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory did not store the line, or another change to the account held its lock.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/marketing/accept",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`version`: "2026-01"}}}}
  })
op `postSelfServiceMarketingAccept`(
  `requestBody/content/application~1json/schema`: {
    `version`?: string;
  },
  `responses/200/content/application~1json/schema`: SelfServiceMessage | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/self-service/export",
  "get",
  #{
    `operationId`: "getSelfServiceExport",
    `tags`: #["Self-service"],
    `summary`: "Export your registration record",
    `description`: "Non-secret attributes, status, provenance, consent and links (#1395). Secrets and the raw federation link are omitted.",
    `responses`: #{
      `200`: #{`description`: "The record.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Self-service is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory could not be read.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person"
  })
op `getSelfServiceExport`(
  `responses/200/content/application~1json/schema`: SelfServiceExport | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/self-service/export",
  "post",
  #{
    `operationId`: "postSelfServiceExport",
    `tags`: #["Self-service"],
    `summary`: "Download your registration record",
    `description`: "The same record as `GET /account-api/self-service/export`, as a JSON file in `files` that the portal saves (#1395). It changes nothing and records the same audit row. It takes no body.",
    `responses`: #{
      `200`: #{`description`: "The file, or a step-up when the sign-in is not recent enough.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Self-service is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The directory could not be read.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/export"
  })
op `postSelfServiceExport`(
  `responses/200/content/application~1json/schema`: SelfServiceDownload | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/self-service/sessions",
  "get",
  #{
    `operationId`: "getSelfServiceSessions",
    `tags`: #["Self-service"],
    `summary`: "Your sign-on sessions",
    `description`: "The caller's own sessions: id, started, last seen, and whether it is the current one (#1395).",
    `responses`: #{
      `200`: #{`description`: "The sessions.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Session management is off.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The sessions could not be read.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person"
  })
op `getSelfServiceSessions`(
  `responses/200/content/application~1json/schema`: SelfServiceSessions | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/self-service/sessions/end",
  "post",
  #{
    `operationId`: "postSelfServiceSessionsEnd",
    `tags`: #["Self-service"],
    `summary`: "End one of your sessions",
    `description`: "Ends one id from the caller's own list (#1395). Ending the current session is allowed. It does not clear the caller's cookie by itself.",
    `responses`: #{
      `200`: #{`description`: "The session was ended.", `content`: #{`application/json`: #{`schema`: null}}},
      `401`: #{`description`: "No access token.", `content`: #{`application/json`: #{`schema`: null}}},
      `403`: #{`description`: "Session management is off, or the id is not one of yours.", `content`: #{`application/json`: #{`schema`: null}}},
      `409`: #{`description`: "The sessions could not be read.", `content`: #{`application/json`: #{`schema`: null}}},
      `default`: #{`description`: "A refusal or a failure.", `content`: #{`application/json`: #{`schema`: null}}}
    },
    `security`: #[#{`portal`: #["account:manage"]}],
    `x-access`: "person",
    `x-mirrors`: "POST /portal/self-service/sessions/end",
    `requestBody`: #{`required`: true, `content`: #{`application/json`: #{`schema`: null, `example`: #{`id`: "no-such-session"}}}}
  })
op `postSelfServiceSessionsEnd`(
  `requestBody/content/application~1json/schema`: {
    `id`: string;
  },
  `responses/200/content/application~1json/schema`: SelfServiceMessage | AccountStepUpAnswer,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`:
    WithOkErrorsErrorEtc4): void;

// TRANSACTION REPLAY PROTECTION (#2447). The index says which operations
// redeem an identifier. Only the two probes do, until a later change
// decorates a real account operation. Create, status and revoke are the
// registry's own doors and are not themselves protected.

@js(#{`description`:"How a protected account operation redeems a transaction identifier."}) model AccountTransactionIndex {
  @js(#{`description`:"api names the caller. navigation also names the sign-on session."}) `type`: "api" | "navigation";
}

@endpoint("/account-api/transactions",
  "post",
  #{
    `operationId`:"postTransactions",
    `tags`:#["Transactions"],
    `summary`:"Creates a transaction identifier",
    `description`:"Issues one identifier for a protected operation of this API. The identifier and the status handle are returned once. A token that can read the account may create one, and is then challenged for the scope the named operation takes. Nothing here is redeemed.",
    `parameters`:#[],
    `responses`:#{
      `200`:#{`description`:"The identifier, returned once.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The request did not validate.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No access token, or one that does not verify.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"That operation cannot be started, or the token does not allow it.",`content`:#{`application/json`:#{`schema`:null}}},
      `429`:#{`description`:"Too many identifiers were created.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not store an identifier.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`operation`:"postTransactionsProbe",`type`:"api"}}}}
  })
op `postTransactions`(`requestBody/content/application~1json/schema`: {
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
  `responses/429/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/transactions/status",
  "post",
  #{
    `operationId`:"postTransactionsStatus",
    `tags`:#["Transactions"],
    `summary`:"Reads a transaction by its status handle",
    `description`:"The handle is not a bearer and is not echoed. A handle this caller cannot see is the same answer as one that was never issued. The question does not redeem the identifier and does not count as an account write.",
    `parameters`:#[],
    `responses`:#{
      `200`:#{`description`:"The state of the identifier.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The request did not validate.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No access token, or one that does not verify.",`content`:#{`application/json`:#{`schema`:null}}},
      `404`:#{`description`:"No such transaction.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`statusHandle`:"no-such-handle"}}}}
  })
op `postTransactionsStatus`(`requestBody/content/application~1json/schema`: {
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
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@endpoint("/account-api/transactions/revoke",
  "post",
  #{
    `operationId`:"postTransactionsRevoke",
    `tags`:#["Transactions"],
    `summary`:"Revokes a transaction identifier before it is used",
    `description`:"Revokes one issued identifier of this caller, named by the status handle. An identifier that was already used stays used.",
    `parameters`:#[],
    `responses`:#{
      `200`:#{`description`:"The identifier was revoked.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The identifier is expired or already revoked, or the request did not validate.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No access token, or one that does not verify.",`content`:#{`application/json`:#{`schema`:null}}},
      `404`:#{`description`:"No such transaction.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person",
    `requestBody`:#{`required`:true,`content`:#{`application/json`:#{`schema`:null,`example`:#{`statusHandle`:"no-such-handle"}}}}
  })
op `postTransactionsRevoke`(`requestBody/content/application~1json/schema`: {
    @js(#{`description`:"The status handle returned when the identifier was created.",`maxLength`:256}) `statusHandle`: string
  },
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/404/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "api",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/transactions/probe",
  "post",
  #{
    `operationId`:"postTransactionsProbe",
    `tags`:#["Transactions"],
    `summary`:"Redeems a transaction identifier bound to the sign-on session",
    `description`:"A probe: it redeems an identifier and does nothing else, so a client can check how it handles one. The identifier is bound to the sign-on session that received it. It changes nothing else. Sending the same identifier again is refused.",
    `parameters`:#[],
    `responses`:#{
      `200`:#{`description`:"The identifier was redeemed.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The identifier is missing, malformed, expired or revoked.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No access token, or one that does not verify.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The identifier is for a different operation or a different session.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person"
  })
op `postTransactionsProbe`(
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;

@transactionProtection(#{
  `type`: "navigation",
  `bind`: #["realm", "client", "subject", "operation", "session"],
  `resourceFrom`: "",
  `exception`: false,
  `reason`: ""
})
@endpoint("/account-api/transactions/probe-navigation",
  "post",
  #{
    `operationId`:"postTransactionsProbeNavigation",
    `tags`:#["Transactions"],
    `summary`:"Redeems a transaction identifier bound to the sign-on session",
    `description`:"A probe of the navigation kind. The identifier is bound to this sign-on session as well as to this caller. It changes nothing else.",
    `parameters`:#[],
    `responses`:#{
      `200`:#{`description`:"The identifier was redeemed.",`content`:#{`application/json`:#{`schema`:null}}},
      `400`:#{`description`:"The identifier is missing, malformed, expired or revoked.",`content`:#{`application/json`:#{`schema`:null}}},
      `401`:#{`description`:"No access token, or one that does not verify.",`content`:#{`application/json`:#{`schema`:null}}},
      `403`:#{`description`:"The identifier is for a different operation or a different session.",`content`:#{`application/json`:#{`schema`:null}}},
      `409`:#{`description`:"The identifier was already used.",`content`:#{`application/json`:#{`schema`:null}}},
      `503`:#{`description`:"The registry could not be asked.",`content`:#{`application/json`:#{`schema`:null}}},
      `default`:#{`description`:"A refusal or a failure.",`content`:#{`application/json`:#{`schema`:null}}}
    },
    `security`:#[#{`portal`:#["account:manage"]}],
    `x-access`:"person"
  })
op `postTransactionsProbeNavigation`(
  `responses/200/content/application~1json/schema`: { `ok`: boolean },
  `responses/400/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/401/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/403/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/409/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/503/content/application~1json/schema`: WithOkErrorsErrorEtc4,
  `responses/default/content/application~1json/schema`: WithOkErrorsErrorEtc4): void;
  
}

@hoisted model WithUrnIetfParamsOauthGrantTypePreAuthorizedCodeAuthorizationCode { `urn:ietf:params:oauth:grant-type:pre-authorized_code`?: WithPreAuthorizedCodeTxCode; `authorization_code`?: WithIssuerState }
