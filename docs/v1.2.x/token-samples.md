---
title: Token samples
nav_order: 16
---

# Token samples

One real example of every kind of token, assertion and certificate this
service issues, decoded. They were captured from a running
development-mode container reached at `https://127.0.0.1:38081`, so
`127.0.0.1:38081` in a value below is the address the request arrived on.
That address becomes the issuer, and yours will differ. Every value was
produced by the service. Nothing here was written by hand, apart from the
cuts listed below.

**Cuts.** Long base64 values are shortened with `…` wherever a token is shown
decoded. That covers JWT signatures, XML `SignatureValue`, `DigestValue` and
`X509Certificate`, and the hex dumps in certificates. XML is re-indented for
reading, so **a pretty-printed signed document no longer verifies**; the
signature covers the bytes as sent. The OAuth access token and the ID Token
are the exceptions: they are given encoded in full as well.

**Three algorithms.** Each signed sample is shown in a classical algorithm,
and then in a hybrid and a post-quantum one:

| | JWTs | XML | Certificate authorities |
|---|---|---|---|
| **Classical** | `ES384` | RSA-SHA256 | EC P-384 |
| **Hybrid** | `ML-DSA-65-ES384` | `ml-dsa-65-es384` | EC P-384 with an alternative ML-DSA-65 key |
| **Post-quantum** | `ML-DSA-65` | `ml-dsa-65` | ML-DSA-65 |

A new install signs access tokens, credentials and XML with the classical ones.
**ID Tokens, UserInfo responses, Logout Tokens and Shared Signals events
default to `RS256`**, the algorithm OpenID Connect requires for ID Tokens.
Their samples here are `ES384` because the client registered it, or
`ssf.signingAlgorithm` was set to it, so that one family has one algorithm. An
RS256 signature is 256 bytes.

The decoded payload is shown once, from the classical sample, because the
algorithm does not change it. Where a kind of token cannot be signed in all
three, its section says so. [Signature algorithms](crypto.md) has every
algorithm and the setting that chooses it, and
[token size](post-quantum.md#token-size-and-what-carries-the-token) says what
the larger ones meet on the way.

**Separate starts.** Each algorithm was captured from a fresh start of the
service, and the certificates from another, so keys (`kid`), serial numbers,
sessions and times differ from one sample to the next. The samples marked
*earlier capture* have no signature algorithm to choose, or repeat a document
shown elsewhere in all three, and were kept from an earlier start.

**None of these verify today.** In development mode every key, certificate
authority and session is made again at each start, so the keys that signed
these samples no longer exist. To make your own, run the requests shown with
each sample against your instance and paste the result into any JWT or ASN.1
decoder. Which door accepts which token is covered in
[Accepted tokens](accepted-tokens.md); every endpoint is listed live at
[`/admin/sts-metadata`](endpoints.md).

The person in every sample is `alice`, a seeded development user whose stable
subject is `urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2` (the
`entryUUID` of the directory entry). Development mode checks no password,
so `password=x` is enough wherever one is asked for. It also accepts any
`client_id`, so `demo` and `wallet` below are names made up
for the request. A client named `sts-client-…` was registered, for the
algorithm its tokens are signed in.

* [OAuth 2.0 access token](#oauth-20-access-token)
* [OpenID Connect ID Token](#openid-connect-id-token)
* [Other JWTs](#other-jwts): refresh token, token exchange, RFC 9701
  introspection response, UserInfo JWT, back-channel Logout Token, WS-Trust JWT,
  software statement, signed metadata
* [SAML 2.0 assertion](#saml-20-assertion), artifact, ArtifactResponse and
  signed metadata
* [SAML 1.1 assertion](#saml-11-assertion) and artifact
* [WS-Federation and WS-Trust responses](#ws-federation-and-ws-trust-responses)
* [Shared Signals: SSF, CAEP and RISC](#shared-signals-ssf-caep-and-risc)
* [Verifiable credentials and status lists](#verifiable-credentials-and-status-lists),
  the OpenID4VP request object, the Domain Linkage Credential and a
  Credential Offer
* [GNAP access tokens](#gnap-access-tokens)
* [SPIFFE SVIDs](#spiffe-svids)
* [X.509 certificates, CRLs and OCSP](#x509-certificates-crls-and-ocsp),
  including ACME and SCEP
* [Kerberos tickets, keytabs and SPNEGO](#kerberos-tickets-keytabs-and-spnego)
* [Second factors: TOTP and recovery codes](#second-factors-totp-and-recovery-codes)
* [Opaque values](#opaque-values)

## OAuth 2.0 access token

An [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access token, in
every mode: `typ` is `at+jwt`, it is signed with the realm key published at
`/oauth2/jwks`, and `x5u` names that key's certificate chain under
`/pki/chain/`. This one came from the authorization code flow (a browser at
`/oauth2/authorize`, the sign-in screen, the consent screen, then):

```bash
curl -X POST https://127.0.0.1:38081/oauth2/token \
  -d grant_type=authorization_code -d client_id=sts-client-k2AztGZP5HU \
  -d code=qVqFgarG41wqzJk_HdOcC9ZJoLT5iY4A \
  -d redirect_uri=https://client.example.org/cb
```

*Encoded:*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN0cy1lczM4NC1mZTczZmMxYSIsIng1dSI6Imh0dHBzOi8vMTI3LjAuMC4xOjM4MDgxL3BraS9jaGFpbi9kZWZhdWx0LzYxNjcxMmZlZmY1M2UwNzYxY2NmYzVjMDAxNzVmZjQ5NzU4MGY1MzI2MGQwM2RjYTUzMTQ5NWY4YTgzN2U3OTAucGVtIn0.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsImF1ZCI6Imh0dHBzOi8vMTI3LjAuMC4xOjM4MDgxL3Jlc291cmNlIiwiY2xpZW50X2lkIjoic3RzLWNsaWVudC1rMkF6dEdaUDVIVSIsInR5cCI6IkJlYXJlciIsImp0aSI6IktUUGJKbUx3ZmxvUERmbEoyWWQ4b0EiLCJpYXQiOjE3OTgxMTg5ODksIm5iZiI6MTc5ODExODk4OSwiZXhwIjoxNzk4MTIyNTg5LCJzdGF0dXMiOnsic3RhdHVzX2xpc3QiOnsiaWR4IjoyNzU0MjAyLCJ1cmkiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9zdGF0dXMtbGlzdHMvYWNjZXNzLXRva2VucyJ9fSwidXNlcm5hbWUiOiJhbGljZSIsInNjb3BlIjoib3BlbmlkIHByb2ZpbGUgZW1haWwiLCJhdXRoX3RpbWUiOjE3OTgxMTg5ODksImFtciI6WyJwd2QiXSwiYWNyIjoiMSJ9.wnp-kCJtDHjRIfDOuc0yeKTiDyT5hYh6ubOOGcwooSS9dZJ3IHRYLAaoWpNNwXHAYPt0FGTJvcNHJFqvMMTp8WF7JgHSATW-D27ZJFpnPCuZDkxwPQ8qNhJe2w0jIUfg
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "at+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "groups": [
    "developers"
  ],
  "iss": "https://127.0.0.1:38081",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "aud": "https://127.0.0.1:38081/resource",
  "client_id": "sts-client-k2AztGZP5HU",
  "typ": "Bearer",
  "jti": "KTPbJmLwfloPDflJ2Yd8oA",
  "iat": 1798118989,
  "nbf": 1798118989,
  "exp": 1798122589,
  "status": {
    "status_list": {
      "idx": 2754202,
      "uri": "https://127.0.0.1:38081/status-lists/access-tokens"
    }
  },
  "username": "alice",
  "scope": "openid profile email",
  "auth_time": 1798118989,
  "amr": [
    "pwd"
  ],
  "acr": "1"
}
```

Claims worth knowing:

* `sub` is the person's stable subject, `urn:uuid:<entryUUID>`, never the
  user name. The user name is in `username`. An access token carries no
  `preferred_username` (or any other `profile`, `email`, `address` or `phone`
  claim) unless the resource server it is addressed to declares it and its
  scope was granted
  ([Applications](applications.md#identity-claims-a-resource-server-wants-in-its-access-tokens)).
* `aud` is the default resource, `{issuer}/resource`, unless the request named
  one with `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).
  The token exchange sample below names another.
* `typ` inside the payload (`Bearer`) is this service's own marker. Its doors
  read it to tell an access token from an ID Token or a refresh token, all
  three being signed by one key.
* `auth_time`, `amr` and `acr` are copied from the session. A
  `client_credentials` token has none of them, and no `username` either:
  it is about no person. Its `sub` is the client
  application (the `client_id`, or `urn:sts:client:<client_id>` in RFC 9700
  mode), and its `roles` are the roles the application holds as itself
  (`roleMemberApplication`), with the roles of the application it is for.
* `groups` comes from the person's directory groups.
* `status.status_list` is the token's place in a Token Status List, where a
  resource server can see that it was revoked.

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 1,009 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 5,458 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,306 characters |

*Hybrid, encoded:*

<details markdown="1"><summary>5,458 characters</summary>

```text
eyJ0eXAiOiJhdCtqd3QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9wa2kvY2hhaW4vZGVmYXVsdC8zZDkzNWZiZmYwYjlhY2Q3M2RmNjQwOGY3YmZjNWY0OTU0MGM1ZjUyOThlMTI2MzhiMGY3MGU4ZjljOTMwYTM3LnBlbSIsImFsZyI6Ik1MLURTQS02NS1FUzM4NCIsImtpZCI6InN0cy1tbC1kc2EtNjUtZXMzODQtYTg4YzM1YmUifQ.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsImF1ZCI6Imh0dHBzOi8vMTI3LjAuMC4xOjM4MDgxL3Jlc291cmNlIiwiY2xpZW50X2lkIjoic3RzLWNsaWVudC0xcThVVm9JaHpnayIsInR5cCI6IkJlYXJlciIsImp0aSI6InVyS2EzcHpyTmlxYTFZc0pPS0lsNmciLCJpYXQiOjE3OTgxMTg3NDIsIm5iZiI6MTc5ODExODc0MiwiZXhwIjoxNzk4MTIyMzQyLCJzdGF0dXMiOnsic3RhdHVzX2xpc3QiOnsiaWR4Ijo1OTMwODI3LCJ1cmkiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9zdGF0dXMtbGlzdHMvYWNjZXNzLXRva2VucyJ9fSwidXNlcm5hbWUiOiJhbGljZSIsInNjb3BlIjoib3BlbmlkIHByb2ZpbGUgZW1haWwiLCJhdXRoX3RpbWUiOjE3OTgxMTg3NDEsImFtciI6WyJwd2QiXSwiYWNyIjoiMSJ9.t-I1CdKcZlwNGheCJbpB7qRRbE1Get_cNTP4CsxIIo2pTOstMym4KiPb2sZAWEpnsAfjYkTx6mEyqR3_ltM14qGac8y9zxpjymVwhm7SANqiN5JN5t1RmsubuggcaMKAo9qbRV3S063Vy11XxO4X2N4B5mxJcft9pIBsSjoCa3qdauIJyohyaPdDRMnu_m-XcSxBd6P-CeC7ti9rm1TgrIlBjejSosMXigQ-y_SO-eqvnQokKUL8wZixz-YUUhaGr78Xo5JqkWZlTRs_9WPDbkjH57n0cE-jdFRZE1i0pZPyMAjfw9OpzeQfqLW8C1DU-PvOXsnkb0UDEkB6lbNy2DPwenOtZTJHB6oaRGWxVbVEDh_BMBJ2tupofZsMJ6_0xPEixTqcQ2jFA5mPDpsb3o5CprqGVsH-05x1hcS-Sje4a8RuLP3hNLW_mKltRfDvc76fRIiV0IxoBmmqwMNu5utIHL7pJAuZVme8ofGpPIWDmsRSUSnpd22gfqLEymJeXryzi4xj30WqG8reEM-72aBkGASAsf3gUXpXmt8VfH59ZzByg9UJc5uoUcu9PJk82IzBTMhFUhB5vQPAWcy1jj87LXq7cKKzCGBlk5XTczc_Nj02KAI0rOZ1Rjhft4Eb2EtSlPG3zv4lfPmPeu7fWcHGpAagN9WUidRAXO31K1B6nQpbk1Of2PARUmuITI5lGFlpajfr2EdZeYiikHoKMvM_R46IXi38NdhVC7JjeVofq1VhZS3G3tQWSFXWXoMv2ujQ78WV-EM5GwpG8rFGh31zWsAUxmnsMv9AYbYik_-pPcSME8OHo7VFc6zr_QjLQzyzMo6c_frDws2NdzRb_iloiMByvUOgkADycaXF1HZdTel2wTIuVJI9oQfYu-wDt9bvkNLQjZaGy_eHtuc366tZ03BH42XJlq7losRg2WDJScV9Iw2Wt49Z_P2YdHvTzS73N4thBP8aIU4SVBbmVKwzqcsD36pOPwvKR8fGFHiI2GcDUVUfC8gPFaPcgzjPjMEP8XS3JHz-Bg-RYKgl_wGQdrrLZ_4-B1UK1YkvGwP_pPrYfNn4OsWTmt6kAG464zzBNJZtvhrFSwtK9h-WcLpTCo4YU2s0eDRNICtZoUsakHRwLWAPP_hgHFHlzAGfemBwMP1BpDTScloTdJGq0jklegYdBClhdCv1qUdwrtIr4iSIDe8nSkG5N4Q75YZS5L-EcYQWdPnscfUrPTcgSolypHKyux7tOO28NJrGJQm4VsWpUeIBlMOMhymwXLiIB2vQ1bWJXBd27Mwwd3PI8OUCqZwHlUEW2Ebk_Ox0tfdG-NebXSke8YJYulZjfpNEPl75apihc663oAipOwCVcP2EVEdMNPBIZeryOASHVBWi6qx2Mdfg64Z_63GBN3SlYydCD4ntHvCDZ_Fj-g8qOB6wBKILPOKjmjlIwLKTBMcRvDmYUOLMdOgY18LA6cjZkOEzZpcCWwcXTRpVhiQKqSOhF9bBL8T_t2MlgyBX0LDsNCIG6Ll7hOfGZLF9XJ8C91zDaSCTNyToNF9BdHLfQKMaAiipuUXr2aSrFeH3m405TZcbwM9jsyinR6I9wxXGfOCARbOvLdXTnGHtmyDPobVWr2C9kJXTguY57bNHRu6uYwqs62ZPOQ50jCFEfSLB9d1uTwRq6eui8t920GasclOWBI_Iu3E5beYCB6naKsQSpHJ7fzGJTod8we2ZVkF_uximGf5ApPjXSVYDd_4ceW4lwR702hw5tYc9mg0H9-vVCXWCk2wita53dBVJn-COdzdjV3lk3VHzNI6FNmGZPhETEfsXoMwsQFpvOJ-j7H55tdlQeBdw4kFm-jMC6Rr7UJzwMpO4tJsoKBsqaJ3vw3jYC1FbuQk5wsk2nR-f-pbiH91rv_j4aKKA5i8ljjiwv5cdMdzZhhnKcMnRF_ajXqWl0tZatEQ-_3XEtpysvrLv8PZk9886Q01qyelfYrUI_GspZnNv61pBb58Tj8fD8qcsDyhYyngdGHEUbG_lqiv1QtFizBnzKRlAE_I_FiNg8_J4rj4wiMwsmMTkx-BakX1O8NCYM6OFI4vuifJ88M4CJrP8K1dyst6sZ23SJ2muaMFINbrc-qldaYWWcO5KiBq_VMh0SxpMPVpCFgYWum2bD8wUjNPW2EoQ3-3RbktcxAs_VL2LzukzRtD1Dlp_7QPExNj7BipO2kg69qDP0U2pptIvIYlKDoGcjHzWcQ1sEsonAAD_MwItt2tbsTtvDfn6hNiUl8JVnsUpz0vn5sjt5UcOJfnnlSBtENSbFEBL6AuSQBiQmA4S3VKzmbZf_0fWL5EXBSU6O3LBcXEamEAdHBKt9KPA2sDP2GeYCGm74Vr5S-auOFV0pszoC9vLyuq0JQ5iRn95z4wPnvpArNhuF-bVsS7KS_3rBXPZvwAzh7L0zOiAGjeEFnV1fEPHPKf5KQGWZRKMuKkgUdyTfsjgfe4doeuJhFfryuw56m5EPDsFeSJedsBZMInuWzqPHRhDeXzUXkgTyKdBBk9PxXUpZbsskMu2TKcdWeHozvQh-OqHfvNc1PKupj-SthUaQTrhNZfqKLFopjCGRErmT3Y7M2Vxg7qpqSSmHOC5FNEbtOm_SiB19pfHiglbQfulypo2-enz8cEPXyb_4RZqdgOsylpVo4vCnR2OiEhNa7_FLs218rAJ_t8uaIG3y_Jc5ttRBRMfzljgsJnswiVJgRctIIpa4C-LrPU9XnaxOWysuM7mIzIFkem6rraJxGqMgLyxH7vFwyISLajftkaJMTOcO90WP7u32jFSC-PzyyPeGTqz2gAq-vI69xWEAWGXyzEg2tHQgYRhsSw-2REDN50NXarCVu2ft2RBa-Vzk_T3vMdApwVg2sqmZcuNINlrH5rDg17fyirG9e73O3zyXxWi696_6Mh4julCk9BQU3MGpPF60FjByYYc57OxaHy45-Y0gnnNyzWWW8e6FE5yKFzV9ZLEkioDcSZhWZMXUOo9Wwq7y1sg59C5JyonMQMHHTi1NyhL2RaQzC7fsdSHjI0L4uRjFT_ViLhK-ZBjEUknsOFobYAhWtyVwyFxTqStOoU_rvkpLfw2ldUlgkWM8ve-l9zO_0TyDEzhSqjuPDsaAPjjkuwxXVwEiMFCvNtU1ykRszaIpWik0zeq9u8f5S44ilf_0DF1oIeqSrsIE55ngKbCckM7k5Lk64e-HQNJqzazdTmjr33c022ubYQefGz_o4McIvnDEnFOj-NRCr3Bua1cwRvgq_ZcfqLBTnBbVW9DlzJOiy_cGRkqusTnRJ6zyNYMPmNE-F-tFU5orpOsbW0NtD8k1THWn7xBb02DV0RrGOWp-Ur6rMQQZ1m-8LmfGxWsdKgz1pMqPM7rffchpS_YnnAVYBEKLLZW2x_IDtRuRtRi2-io3VFuD3efyGzlZeZSkmTcIFdrzijiyAQ9sxHL2gzd4eTC5woN-WR95fh3ZAzvlnDmXfvNKO-UhKjXp2-2PzOOTgJWbrxdM77CYS7hOqpinoIWQ-SBotcWphajtne8adhlH_vjfaPBK-tBPTaye2aNjArOoyGyRQ62uAuVeTRasxuxGnkI1OLtmFK-j5PSLKOQ8nigzobErVYORrbB1-T_J8MHIX2O62FgfU2kNEgFPJ5j7kUjtHXjNnnkR5A6VyhhyzvFkbkHev8jpUG2YJLdx4-VqTytbMcOuF_8COFA5Dkl1SM6KG4x84qiyhOfNe9dcGDPcS2B2s76l40-70Q-D3IyONI_a0W0HEuD0LaBQI-cl7x__TMERQmQIUXiRYNFW7aCbB3X_Dhd0gho-SeJmMLfxl_mBaHDZTiES9-wmCcfRI2iEfnAenyfgh_4OPdRlORG-ZuMRkADH8XSBDGXorWsYZ-JjthMSN1gNnDz1DLNDylfem3xEMoLbFBF2SmvSBroqAuIvpbbh3Y157BqseJ7yB0O8zbu4bFLUrY7vc5xmZ6CfLo6dX-VEW36nZOihz8o7UgA26RKtCfQ-HFpduRG_zcyuAN6dHQnHym_PeU-TE7bEq7YG5v7NuKuPwCGiKbwHyTJ6oHs_Q7dXwIs9PkC0rH7ocptpPzQmxmTXmI7a3MEPv8C4FsuFK42eZwRh8mwamh4WoDQE1cfyIplWvG0VUfElbwMXviTQFAEe2Pyo6yqydCBe2x1ZWlhEcf-5ayxSYkp-bNYe9-SiQd20v_-q2bynpNUsjXCzL2flpcWLL9EJ1C4RSA_i97jpkyfdBxzBehWrbxWZxU_ulnmPW-bGuDQULFG674-tXsw-a5YjdBhN-2XTzIq42RYkccrjezPMRURtm5BQnGwwcPN1dsKOz12mvsRFiItg6zJ0vcoLGycndMEpdPc3_sPEa3N3vsAAAAAAAAAAAAAAAAACQ8YHiQqMGUCMGsxEWV9s2JmCbNquPZX2tEIVnat8EPGHRnqvW_Y7um18XFAZDdu7MDyoOHNPx9voAIxAKH_7TXjhSBhlJT1Ohskbzum83BIiW8I9NMXb5zxRKTk-CveyYFTK9f6vRxYQ7aGdg
```

</details>

*Header:*

```json
{
  "typ": "at+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded:*

<details markdown="1"><summary>5,306 characters</summary>

```text
eyJ0eXAiOiJhdCtqd3QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9wa2kvY2hhaW4vZGVmYXVsdC9mYzEyMmMzYmZiM2IxNTY3NjFmMDIwOTU3NmRkNjhhNmM3MjIwYWI0OTliNzY4YjVjZTg1MjFkZjc1YzdkZjMzLnBlbSIsImFsZyI6Ik1MLURTQS02NSIsImtpZCI6InN0cy1tbC1kc2EtNjUtZTQ3Yzc0MzkifQ.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsImF1ZCI6Imh0dHBzOi8vMTI3LjAuMC4xOjM4MDgxL3Jlc291cmNlIiwiY2xpZW50X2lkIjoic3RzLWNsaWVudC1sSERfdDBtVkhpMCIsInR5cCI6IkJlYXJlciIsImp0aSI6IlBmZTJzcmtvekRLakl3bkxyaHdsZEEiLCJpYXQiOjE3OTgxMTkwMTcsIm5iZiI6MTc5ODExOTAxNywiZXhwIjoxNzk4MTIyNjE3LCJzdGF0dXMiOnsic3RhdHVzX2xpc3QiOnsiaWR4IjoxMTg3ODczOCwidXJpIjoiaHR0cHM6Ly8xMjcuMC4wLjE6MzgwODEvc3RhdHVzLWxpc3RzL2FjY2Vzcy10b2tlbnMifX0sInVzZXJuYW1lIjoiYWxpY2UiLCJzY29wZSI6Im9wZW5pZCBwcm9maWxlIGVtYWlsIiwiYXV0aF90aW1lIjoxNzk4MTE5MDE2LCJhbXIiOlsicHdkIl0sImFjciI6IjEifQ.iCVRhK1g8SSQOlX_qBdVdwR1hT5vkrkYvbPfluiPaDEHCj5t-ouIfninDxjBmdKc6c1g9t8E0idD4DiiDdZcconS0EGL35AglkAntdQS5McIFswTFSfCzOrdlczwpYSuwV1aHrR_FwDF9nbCpCmdZGW6yq0Q4_p0kUVoS1yIoi-hhGMgFLEht1m2q-geitJnzo2o0apvoQorXGdwJUFtLKleTVQ38VamtFZOMfhlOPIQARKbYQ7gWi-J1BBmZbttIK01TpfnEZB8qbc7FMeuTc24-0ISXtoDCIOuXgPqr9gP2E5nklZAW2btPBXQW5MJMG0eebrMWetUezk7JEjNwPsccBrvBQROAr1lFIvVMrfE9f1Hpf5fSkkwjYdomuYB1HY4Ou1oCHsRQ6hYvJdiha9LcM3sDVqgYrK-4Gh5zku_68-SdePGy5Xft4LL3gvx7Or_IEcu4aKjCk2A73PCJLO144MUPUkH4beexNyY8q3k38s2qYL9j4Llaotq1wILpsAF2tnRvM1mznEGbrYtK5SXvnAOz_JHjg9RI7_8ePy3vfS3tVKg4Wyd8Ez59thF0NvPmrO2WOQn8Hmy_45ARy8uhJtukAaPr8VquAdcfzilJB8Jk6CNtXjCKjm7c4ULn5u-n-fr8KH7zugivn_QEdTurGj1CVtq4KA-UgcaB88cAoi0dMQSCGTziFaGsaLTYXQn7cE8r0woUNGtL663_Hu0D9JhzamVsr1orsfwB5kuKiZZUScFf8cHEz8NVggzbHQ1Xyl4ts9gVOdO_HNvnY7Ai4P5DzMMel_4HxvkNpNRVu1Pm6YCgm5e4dYi8p0g3FLlv-rtY6NX9dYlWVB6O5RLS5aYS1m439BYvrObm7h4S9_rlTTICYV2tARtU3WQjhPSV3hkEZljqb3EDAt9t3ARAbVBjDz4_2g76yZGgT_cPUsaLqvj99-NwHYaQcnXK7EmLhMLwGbBnfz49nJ7w0PHdQ1JSge7G2cmOhBzPfE0nAlUEvHBGj8D8j5bTtvWJmy4P8jNUeIy6DcrSVqZgd9mWMjwvTarjxi1l8SxSp7d0w2z1u3UFcGvZi2nen8ckOMcrvEXiwfbo9HaZz9PQ0i9EjCBZlPguTR16v4VbbhaBzNryIep9KwevBK335V96N1HgUjOw-eDdY3saYFnANyCe5JzjlWATfM0l0wMhXg4g9l8_lsVu4cMvk7Hu8GSlnlwrVyUvVQcY4waDPFllJxk_nX_sHa4IQqrNa4l0bDHb4vrQCfE6gXEQRKFT974hwOqxK3eNdMSjCqMten3SHIiaoqfQzZQYx3B0WNArWQjrRcHvcgpGptZlUcidQJtQxImXzte9lBBlSeVV_fZ9HoozJ8j9LMXsaX17if_38aXiHhWHk74MYlqHCB4uLWVufuqPy-0vxeznG434-FMJioM77ILhRFap8yTrkZRKH2gkq-ymZafubDsUE47uinGh291nSxffW494Nuv2A1sJte0OfRsxCFrp2a4o-jk8nODVl7qwtp-wa1szqXgL8k-fXosHBlYJT1HyEl2rP5SfF4MUtlvytf7OVnYyCO1KnzO6U35KmN4sJymc6VwZt2FHmkhUbXQl97RIS9ItjlFNcz6Zc_Ku8hVoCxVItaDLAqLsCC0m4DEpDK4wLoCTHVNHwE6VXTaXhSCYK0mQbEbwaLpIFneY-N9GTJ0yo_P0B4uF7JMw6oVjTpsGG6uMX7tcbeQv9C-vifgIQvRaks11hMBPT4re6Gbd5aRmQDe5sQB4BgMFR3H-wkkTxoO4vKcy7JIMhZ4C4v3_cSqt-l9YBlMZWOe2QJeMHXptdOZyv_PZOPJb09cUZ8Dzv5fxba3pwq-jKzls8lH7Zm31mthXxv1MqPAeF63OYw6BckyPiHPbl1GW5gy0aodQ0R7oro1zhr2XxaeNhSuXGQWQbMxrVh1IkB3Md9WUfwhJ-CROMQPrVKetacl-lwynLPAdNN7Sgt_hjFosCxPBuUwY06m_2xnsD3V9x9h_K893Ln_XibOHES7PhdoNbHQ5sdDsxkdeBj7cHWrqYJ-zQl2wEHQDRnx6vJ5DlAZKMukpVRK9dYXEjQK2flEgy8DsgIJJfc9Ady-RGfecK8RroSaDpwt67H3JVbZKBHibhF8RDnyPdRw5O_xlYfDacUu_BVktaqNh0pnDznLvisr7laeatO5AnAw6mauYB6YcgW0UYjqmJQgt7IIF0-PnAq3TsAfqTbyWKruUGAf_Y7-2VEK9YvEh74B9A-Y5TjCb-t4LI5PySo--pG84lryCK5mPNhMwZRvU3F_03YYnjcecyx8hRg72XgVdEXDFL-0Y8ah7sOhV8M5sLNPiyk47d6L1kHR0kagepeKYRen5x099iim4e8DMM5RywPS9f2U1hA3x4a8epNoUV86w6R5Ay7OD_m_2V9DWorLUg7rLnYyJaXcjkNU0OnY9yBxABgbiNvwFnTlCWOaoOmHbbPA5BIY60djR0fAfSmVYpAEN2v2gjoQuLiftU1i2XpwCVN-QA8lA5BmYpZM_nIB_vzVF4o2q7UrlJ23KsCrr4F8n4UEK7zU9Xsm2IEx0HMzACwgRw8fRphK9GGAUrDd3v2Yc3weN462VLWYBX-rbZ1DYFalb_bXHxT0BgHCTCM5B27ia04gM2WDekp_OXzVfGqC59Ca0tYa9OoPZaldekbmSjGOWO83J2NbJQza01MqKPMWw7ZHoqplXOOZWOBGokVdJCuIYapnWQUxDjXg4Uo-M_5GyiUy_fQa0CA-rMnRlghl_w0Zhd0YX2obCT63TxZHd01OJKJacYQrzzYo79SDHPH45PKVynMSFXVMTH0LkqoqTwht6Zpy9caU2xlYmhDrlY2Z0aT93hnD9x208WDkeH0MmFqW0yUY_4AYQog3FXicwYRZvFJU6eNJ3pL-bvHpcackJrBbnWbdB_f3FKhPrdxW7BKAmxlc9UJmMVjQsPFV_J46PFFFvXkNe19hTk5HD2D0CiI3RJtr98U2Xl40NmVM3YRn-P4rLuGQ5Zld4iclOFdETA8ZlvQWD3nz0jiHFGqAXnoHFGYOHmSeoyzU1FbdVOe3BDOzWMqVFTbZFo9FYmJk_zdIGAtnV31pGAGEC5KOwPdSgJCi51IVJ8BwDH-IvcC4ddHBEp-D-CvkOlPAgIBIVPB7eadlkdsL941uSFcqjt7DIODTT1_3fAlctSRqCZq2pQzrxipTVgDn52mAdB1d3axjsSa4nRHEdLumbjmATB7Vf26b9ptX3VUvSXHVkE3A4FuX1vX3I89IV0_gI2rVaLk4P_cbvzK9I1_460xyNO6flz1sLHDHP6D0RiaK_BzyB0kFFtI-_c45GvslYsTxjf_loebMAzLvG7jySZIQjsLAy13Cm0E2Fmy0sA1hBa2f0U8-wdsYs3t79XFeN0q28olJwYeJMwZ9SPwBHwfuP-jTmzKuwcTJov89TJejjBHOfH6wbjrfYwJ-yK9UmJMjpjpS0FaSNIdgnqiMo-oT9M0IihZprIUAmr5Smx65g246HtDxniV0PzTPnMPExnBwGtY93lQP4CV25umCxgUfyWGCaNpc6vRGfkqeINQlYnZv0hb8w0HotuKFxs3izmo8XDL_nEjsh771Vu4mzGx2aldkKcwZippdkSI_bKrGBKoJXSdmNeNjJPdHi2sT8M5GoRloG6W_xKvsRFJ_kA0dU2O7GW3mkFfi2wWEyffyfFZPcW6FrA6nzt2pys1tOC9xFH82y-5-SvAgq9kN9TQAQbSXclojRiaUWAD4GCSQuQusEaVFHEfc1UKlutElbxWHrbgLmOtCQWhKgfj6ktpwiR6-yzUTNDsSmZhRXIutotLSOwq5rhOW4EhIRab2c-NK_jMHSNDj6JNY9ZtQY8Ykmsk31rus_SZOr08vCE5CqJPYHtv2dOmiIvY2kvuKKWRU0qhKGsqa6ctBKuZgesWkw8dzl2Y0-u2vgBd3AYGFME3NNPKf3TtEJNl_c4yZK1OABo4krloA7okRojPJq6EwblrYhZoH_X5Tmo1XWdQXypkxFSjp9ceDLssjGT2c4vpGfMUOlFDxN8gccNRWG_rSSck353Kw5ey8N0heZ_P1LTfHF6MhtqRtGxRquU_70fleWT2Uwv3DHX-ShHqHdKZplDHX1fGG0OS1cVD0wJf7HOLXCR5dVmqeXHjnmznZoG6Fwu3GVh-QWiNAb2yUZ2XKQDyfFpQAI-dA9yrHiPalbPNwj4CeFtTkiEtuMYRsEglPMHQdK-bsvrwwPcjTtuz6UPYdUZ473C4o3PF8wcIxxqymBNd_xomdEbOvMgD5yd0ZC4ZCOJ4MSU9ygqSw_AAJQVSEk8AaQUZub36M0d7-MlmN0tT8AjhQbXmEm7zC2PH0BQcPTWxwr-8AAAAACA8ZHysz
```

</details>

*Header:*

```json
{
  "typ": "at+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

## OpenID Connect ID Token

Issued beside the access token above, from the same token response. Its
`typ` header is `JWT`.

The profile and email claims are not in it: OpenID Connect Core section 5.4
returns them from UserInfo when an access token is issued, and in the ID Token
only for `response_type=id_token`. It has no `typ` member in its payload
either, where an access token has `typ: "Bearer"` and a refresh token
`typ: "Refresh"`.

*Encoded:*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6InN0cy1lczM4NC1mZTczZmMxYSIsIng1dSI6Imh0dHBzOi8vMTI3LjAuMC4xOjM4MDgxL3BraS9jaGFpbi9kZWZhdWx0LzYxNjcxMmZlZmY1M2UwNzYxY2NmYzVjMDAxNzVmZjQ5NzU4MGY1MzI2MGQwM2RjYTUzMTQ5NWY4YTgzN2U3OTAucGVtIn0.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsImF1ZCI6InN0cy1jbGllbnQtazJBenRHWlA1SFUiLCJpYXQiOjE3OTgxMTg5ODksIm5iZiI6MTc5ODExODk4OSwiZXhwIjoxNzk4MTIyNTg5LCJhdXRoX3RpbWUiOjE3OTgxMTg5ODksImF6cCI6InN0cy1jbGllbnQtazJBenRHWlA1SFUiLCJqdGkiOiIzdU1MaE14dVBOelpXTXI5eS1RRWxnIiwiYW1yIjpbInB3ZCJdLCJhY3IiOiIxIiwibm9uY2UiOiJuMSIsInNpZCI6IkI3bVBuNnVNUkpYNUJSOHI1V0wybU1lbVRQNXprX1BKIiwiYXRfaGFzaCI6IjVvR2w0X1dhNjNZRmhIYXJfLXAtX3VFdE5UcUlDUkgyIn0.QsiurkFvs7e-6-CqfCW7ZimxhJMfcya2vyvau-Oj-XKrWhDLI4tOdWit_1UzBKKs4wp2u95BySVSBdsVfKpN9_5TXOPCyzItSY10LSyIoG1QM81vOibHiwKBPQg5uT_b
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "JWT",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "groups": [
    "developers"
  ],
  "iss": "https://127.0.0.1:38081",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "aud": "sts-client-k2AztGZP5HU",
  "iat": 1798118989,
  "nbf": 1798118989,
  "exp": 1798122589,
  "auth_time": 1798118989,
  "azp": "sts-client-k2AztGZP5HU",
  "jti": "3uMLhMxuPNzZWMr9y-QElg",
  "amr": [
    "pwd"
  ],
  "acr": "1",
  "nonce": "n1",
  "sid": "B7mPn6uMRJX5BR8r5WL2mMemTP5zk_PJ",
  "at_hash": "5oGl4_Wa63YFhHar_-p-_uEtNTqICRH2"
}
```

* `aud` and `azp` are the client, `sts-client-k2AztGZP5HU`.
* `nonce` echoes the authorization request's `nonce=n1`.
* `sid` is the sign-on session, the value that appears as the SAML
  `SessionIndex`, in the CAEP events' `session` subject and in the Logout
  Token.
* `at_hash` is the left half of a hash of the access token, made with the hash
  of the ID Token's own `alg`: SHA-384 for ES384
  ([OIDC Core 3.1.3.6](https://openid.net/specs/openid-connect-core-1_0.html#CodeIDToken)).

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 896 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,411 bytes | 5,343 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,191 characters |

*Hybrid, encoded:*

<details markdown="1"><summary>5,343 characters</summary>

```text
eyJ0eXAiOiJKV1QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9wa2kvY2hhaW4vZGVmYXVsdC8zZDkzNWZiZmYwYjlhY2Q3M2RmNjQwOGY3YmZjNWY0OTU0MGM1ZjUyOThlMTI2MzhiMGY3MGU4ZjljOTMwYTM3LnBlbSIsImFsZyI6Ik1MLURTQS02NS1FUzM4NCIsImtpZCI6InN0cy1tbC1kc2EtNjUtZXMzODQtYTg4YzM1YmUifQ.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsImF1ZCI6InN0cy1jbGllbnQtMXE4VVZvSWh6Z2siLCJpYXQiOjE3OTgxMTg3NDIsIm5iZiI6MTc5ODExODc0MiwiZXhwIjoxNzk4MTIyMzQyLCJhdXRoX3RpbWUiOjE3OTgxMTg3NDEsImF6cCI6InN0cy1jbGllbnQtMXE4VVZvSWh6Z2siLCJqdGkiOiJkR3JBOUU4aXJoMWpFRkluU2VsTEVBIiwiYW1yIjpbInB3ZCJdLCJhY3IiOiIxIiwibm9uY2UiOiJuMSIsInNpZCI6IkdzX1UzaGtnZVRPNlZMdkhmT1o3bjlYVVRNZUhldjZBIiwiYXRfaGFzaCI6InRpVTVRcmRJWHdhclAwNG9ENGQ4QU9iTFNhMjRCSWktIn0.nyiNzZOJlPXvLQAxQCAuoRE-71jORLQSiarHfsb8H5X5Wa8pHavcCua7JIQW0h2XHyzHAeJ8PL8L8xvzJ8mfEVnhNVvmESdKGsMOF_7ALqkT_933aiTpeYRMucbE_0SzHmPzyIco2n8BKJLpvdSthg3u4PNgUbpYvKRWDO97zqtWkdfFzKJloiZQtj-stJu98qJLWsclC58BtVpXQjfWPgBLfZNSQCwlQOaBt_BnskVVGY6i29QFE3qLxGlLSlknzxgiXBW3YHSJgY1LUyIIGA9ykfu0QFKc6mZDkBWn6q6IELi0ceZy6YvqAgImnbwxeSeWbE8H5kNV7_rzfI7sH83AcrErd9b7FEyKvWldykmkpuW0JrFSlmiwwY0zG9DLcIrkZsFP-zX5JHOgOOpvtNloXfc7dxKUXZ0x4gWukkDPmfnDWM9jv91ojb-zD4Kp0kHi0XQu4Xbomiv3xt9WCOa_qwqO2MKb54bn2x9DBz2Ebcs1RK2hnEgQyCq7oLEgqpYVZXKLBiCPVKaaxpGCX2E0rjIxebOxLMwR8TW5PAdrjS4RqzWqwYrA7Bks74_whmESKxJgmz7x7Oa8KZoDd4H4NHYzgOk8sAl-RC6l0CK6ZEUxXCVS0Wv0LF7SuCV8NREEKytK4nTbtq2G4WyVHrwR4B4DFCv7s3B6dXBNjs5T_ul1Plcz5qfYo8nGhpY23vETm96-R0cp_ThV9kYpkS2W1kfGNkeky41_9ERHN3osyAjuvd5fuWeaGo-j_4h2CLNhs7zaDoEoclENo0BxU1vqCyR3eKiJajSsXKd29YwzILVWGua96_olKEivEBm2g1B50C8KJnMwg84pW5aQQ0oOHNqJRAEZ-RcvALli7XkO-6OIfDghmd4VVn1XV8xwhCH6NiitH-3WPk5wT27ZpgDu9AE_hpzpJZa7E3q-Z8gvcoPv1LSKI_r1OzL1XZ6mMKjpQ5rKghQqkw6X-L6l4x3zeNeoiSttT-vrpxxkmFjvUNNDny_Z7FH5IIQIFyUYqQRonHT6WGto7h_LIAk3avdkOT9GKO68NOcB5zZx8U6V0K1lRFJPcykDlMJeCAqu0kw1IN2YMboHG3BkzhbctaIKLSY3xYdCj3jVIypv7cIcErEcgT64y4ggSEk0MfjgBM2EykavIdnYRyhLaDhBXP7oM4dX8Nud_dRVtAaxIa4YjYeYK1fHR_ohsJ_yxcoJ_Yh8FH0QDLO7z0H4pjQM1zBgPhJSGFeV9P4iYGTy-2jVCFANOfk1vaSRlliL-8TCFYSLbqqMNxrKt3V_5p8rpf0iW1NFXjYXstYN7IPIJRnOuuzekJ478Gjs5mU9YCWVAiaPRBTO8upW6Noh0hsmpqcb6f02HnL_l0LwOIA--dLXI_zDJ1kCmD9XcLLtAwYWDeZjS4m21DeusIL-zl-ux352LlF5e_-qUyQiTA4cMGkTlOPxTio7LyMXQLADizTCmetcJuhlhIkNJrNCehIBcjnSBcuHI5of6xcq9rn-HTpmNpOnbe0AyCOHCLghlIVx7fOa5A5YT9DkAkS1aErRTvFh2XcPxey6jhTWMIUBc85n8McZq451uAlss8AmZ0GiPpAwJWiKp__lQi_zJa_JTclZl8yMRdPdXuw7Qyd8tH8K8GlNS2tv2cYa97JvlOPwUuphDBCB-IrLv4hNBSymZsmHp-txMe_UEsmETAK5Qci9kIYzkf89bTaeDdY_1RjQ7vsoiocdTUakV49IPByj8gQlB8PfR_uj5gCrOBGMvH-WenEorbXovwQuuQwReRiXTmRprv6cAaHIStEFXOcs1UU6lM-87cEK0mH2z6CzyKX6stYNffM8pssGLREdMXsMBOyZ5klGPqhA2dnWzzFboHN08vk-3wR31MPNAGhpjckGckw0eeitdBfsyFXa8t8q3QyI6uxtb7RWWBA3xkA0rqR2kOrvNrzYd0oFZZWh3L6m2Ml7tJqogEozLTCRi0jL4gqIfIKFSfL6KifCVnTXFKEsR2HD_Hq62lJvcmi6VVuCFgQFBU-qDUepwG7mJ2okef5Pr3am8_HcbJ2ElhLrYJAuTu6cBmfslXbMXxdA_rHQF5CKDw19miONJaBV0uregrreGhqo4HrJ0ZrnoZGTsN1-lKF9_mETi-OL1an8U8O5prIDUQdtGtubvMZwEgsiLh0Nh5XmyUxrh1tYLfraPuA1Fx54U07PkvudTUvwBnaEkGfrll1019hEnqd_LgQfYCL3VxUbe_Q9lWzMGHVUbl-gLRos_0E0XJLfivnCVzu-5lIU7nG1NR1LVpxL2Lb5tuE2iiLhVl18v1--mVuPymSnLOyKKsIYC1owkH94ChIGeNmxHriXBw3ifbhBm2rlBFE5owfC5PTZOjZoETETid9PoGQKLPba3xEqfK2AfbY_v3jsVqSvEAWgHwcYAtDBoNwdvIS7CchCqeJ4ohfvOdRVzHtdhI7ocPLMZw0Mm3GBbUBo2CqlmVmqBaVWqCAIlBrH9f4PBMZDIpe1nZ9KctEEBxM31VrZ3kNqJ_ePOaxefhIrxJpTzNALYIfZqJaAcpOZO8rT5W0ch47dg6Czgbw0pYOwYCYTP5wsnfp-3rd78o5Bi7udo5Q5STDnwg5oqOB9uKma1_OKGFz_0jKgYB7kjz2UBmHYtabXFqDiq4zNh2Qnemf_15NIwpbbBhnKBVaYfXiWy5coudyIVKiF73yA-biiaBtCz5Yupw-3Jtsr4EeuqOygCYmTdF0IA0zBuua3DFoFK5Pqe72_mhMrHN54OHLjuXaAIVPVQhenKtxEj0TLggmUqS8CJ91Sh4YbwMBEEVbUauIZeA01G2jGOpFtEmulVC4C1y-CNSPIWjwdjD3VQrarL7I8Yjh64ucxQo_niuPRP5qgYacLfzLBWQmQZ7F9RruOB2hryqPQSvQoFmitDgu8NU94-1yxccBrvlP9JmwmqObt-ZgiV5M6CzVvaQZU4f4IqV-DSesXtZWNkQsEjS_xYxpAADNVaqdMgQbfHeN5ebu-x3Ck4soMdTPAW9nTsE5D7O3r9AvNSefqoPCHH6H0b1t4Sa2bjBUriOA_hoWVtkMx8u4sFZsA_qS3k0pJzsy987nCqom65TRLayZiKdYk10UpIc5C8l9bQigL_1KIHERCdsNMAPqnm0ebblk8dXiQX2KNbpjQL9dEvLWt7PxI9i9avDO8XaL6mK9tbKxu_OyOfzE89UXAindD_S5My5uLZ7IxPpbilXMkBC4Aqidm1yylkA-qBn1crtYIbixZaV7t1taWayzISvqerXVxh00O3QeS9sT-zicAaXilplxb1prgTvYSyKcld2fvrrEJwugNrOTolYXu6OlHJ3K6FggR01m9Ji-yEAjjp7FeMqqElutqzcFxQD8ZhvCixt8hP4rHwDLKrFU2KlZXUXwE_HxlZ_W0YUEA4joQ0BU3TSnApAvu2oQDGF5gD5wft8gmE6ZDF5IQOey__7MAxJH-q2fg3UUNT6MjmN0t0b5X1ui-_VuFxWU27HUVYMxQ-AWwZClQGyF0t4PCkjynqkaLtDaxlaUcgt3cjf9natPC2BumTTspnMu5eDPZaSath_K2kBoGiysZPDB-W7MP7bJIq_KXJ9svd6BHwV2apPomuf18__YlDYPcAA6edQFnnFtDVB5Efy6qA8U3743n3TEbKhZ3UKqd5h3_9z_qPnaMEF4dmiquKOBfvbDnuOFlMducMLeFh-NyYc7YhaGRg1KN7FRwF6rIEh3eWelGc6yB_D4lxnJEKv_afg3C5XJRtWE7Zi9R3gA82ClyfEEZI0YshPn9K_ZCW41srnYxtGVAd8YuOLf-ec100rhU_OrYqwQnD_vcI7PbgqiAICWZkoS7TzMv4iQpoOgoXhOh8V5Xqylqb7NRedsou-tUDME54z2y-SyQhdHNasNnJzLLUPgE6KGk3SmvhExH6wPI6oqwWZDXig_dROEHDnCwUt5vSqwRuErnI0Ub09-HZnZw2TdQHjeidzNXWoguCppk-XCipEe36O4svtogLhm4goA2AHso-xsTiceq5CZOWbu1olssRpeUZYY2Dk63soRQ6r00buEz580fGs05X-Ghwwrm_Wms5m7eD3FJkAWia5CVPhIMH0Ncs1mtSluISBQPZ-ZpHRVqiGazOdcb65ihMG5z_hLgI6IIYTyuRnWyD8Z_iNMq_auOinkpTBUrTk9k3jLKlwFVwYax3DbirXseKEoC6N43g1K7e2Q5RHRTWzOY18wrKm-5O2yls9rtyzlxDQt4ShpDKOVMwdtx2x2qioMWLNywnN3RBHTMUZQTsbS3qOm4OrqNQnabKgIfPu1MWWZ0ltHp9gsQElJnddVZd4DR7zM1is3X5Bk_RVhnaWr8H19vhfP8AAAAAAAAAAAAAAAAAAAACA8UGiIoMGQCMCwOfJmxtfCtePqymhroSQ-gYGeTZne7W2M1bUT74YLAUndn2_JMDg93-pKsZOO6MgIwOrShR6l8k73WfcbXrbgpycIK_ZL76uSCNN-UCEY9P342-UGrxhJaOFhBOsSht9hA
```

</details>

*Header:*

```json
{
  "typ": "JWT",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded:*

<details markdown="1"><summary>5,191 characters</summary>

```text
eyJ0eXAiOiJKV1QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9wa2kvY2hhaW4vZGVmYXVsdC9mYzEyMmMzYmZiM2IxNTY3NjFmMDIwOTU3NmRkNjhhNmM3MjIwYWI0OTliNzY4YjVjZTg1MjFkZjc1YzdkZjMzLnBlbSIsImFsZyI6Ik1MLURTQS02NSIsImtpZCI6InN0cy1tbC1kc2EtNjUtZTQ3Yzc0MzkifQ.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsImF1ZCI6InN0cy1jbGllbnQtbEhEX3QwbVZIaTAiLCJpYXQiOjE3OTgxMTkwMTcsIm5iZiI6MTc5ODExOTAxNywiZXhwIjoxNzk4MTIyNjE3LCJhdXRoX3RpbWUiOjE3OTgxMTkwMTYsImF6cCI6InN0cy1jbGllbnQtbEhEX3QwbVZIaTAiLCJqdGkiOiJjWTB1QnR1SkEzLUhGRmdWdURnRXV3IiwiYW1yIjpbInB3ZCJdLCJhY3IiOiIxIiwibm9uY2UiOiJuMSIsInNpZCI6IjRFekZ3Y1FtYnZqeTdiaWNKN1VkeV96ejBYWDdnc1ZJIiwiYXRfaGFzaCI6Im1CMzB1ai1fWVBpVUxDUjgwZ0hQaTgybGZpcWVkMm0tIn0.IIgYtMY78ZaWjSHF8c8GLY-j059_vX7TKmC9aU5s-PSjlEd_dXQgbZpclv0wNqBuU-Z224lf38qjqjmSYHJRsv1YysJlYq2GvbKmQ8Dzg22rpnRlt3u5bMLmshrAL_DolfB5lXHMDsMqu2YAH-rs_3NbJMXn5Iem-BOySjbOZEBBuGnStYMW3fYKXDXpIkVXXgS65e0qP83D69RxHwjdQ7l_BdFr9Ntrdtbd9Xz84ws_okZ1cQtxnKUaMYTjLlHUnfX0aSn8Otnykm2NYkU8mIoeBCUzrS27zgFWdRPUvB_ImGsQvp_AourlP74jbeQoXlgIklx7UqK1YYZdU4L8CNVrfI9XXRaPT9Pc9a2t95RInPHJIa6wQ42c-Me7afVvf9zEAB-8PeLzEBz5_r3fH_d5xFLisjRQrGwphQP9wDx53tZ16EB1Hk2g0YPMY84qf6In8jwLWIcnliw4NX92Kd5zHcSlwAjC2P-rvYNMZI-cvG9DN4BJdkN1XCr-g1bNKFJ9pqHrF9ujN6jJhBnxNFocGixtPWLdDuaPE8Euf2f-IEZtTy21NeZneT03TzzRjs7EqwQ2y0cEii535mQNhD5ZMIG6CMKGzlZFsce2j_Tbk1HfaKgWTUluMZF8kF5G6B8pUsYrAy4jtt4TWMmS3qceSkqlcTwksQbnBOAf479q6xptOB9W_Jt-tPrDATwMqEinnWSBb9YMn7mbbI5Kjtwk6Nmi1vvQly2meuIRlW78J6RciNNo0JYp296el4NaqhwnC_w3ZQAHFd-eNes3AR87GZuuqJ_fA8GS90YYtPDfTZB1d3GQwBg3f6gi6Fai6wXxTQylHsGVdfoTT6FFxY6aEVavPkFVh3t9MlsiRYgxXXM-e6msxKHQAG3f7du1M78oIW0_RNEDdarJUggez_3LsmL0UCqyswmOEh438Xf_TjcfL-v7bEDm9owIZ697K0RBiwrVL3MwczWHVYTud68NWpxLscPmsO5YGvlqxDNeqqVI-1yYo77sGBFWjkY1dXJ5yLpl-_guJOo_w9zf2GXd7D8WawSJBl2VBp_dpbd7k-QbnV9ELdbtp67UrY25WPP3g9KRtvmF_wnwcrrhRNXQ5YkY-ZG9_v_nseiGEOnYrxoplbH3Z_Y7tS8OeZ5TwRaMuOwF8DRo8Iht-e2BPEOMh94fib6LKpLYEbRv4Xf-Eb9q4sssMaPtXo_pKsWJRRFE7KCkAAO3nTP7Tnv5VPpbmsphOiP6mmo65IAPA5W677t0U8M-3DF6rv-P4ghSXmdvD_PQPwOJyYC_5M0Vrgc9VkxicwC56P9RH7xzrDhEyjeQv_A4Rir3xZ4zDFjWvqGOC-q8FKQcUNKnpg2WtkoKJKA7uOz0VJsTqC8wSbIHcbRWBVr3WAJveVd9ohEC-DdNxZcd0cPZs05MRq9JS6UYz0gR8JJvLUV30eIkjrtadtZVXXfA437PqgXPqME8-fWynnXsfgAtQq6D2cWTPGoc1E9Uq4L_s05yNX-IKGG72la-Iip0Ru5EHfFM6jM25UzMmrN02xutLSu6tc48PrCLOiyTvgJ8deM9VpFykFThCCsqTt11Ck8RyC51KMHXxqXzBwnYjPizpjskCSRnExOyBx9AHTiIWZzDKJlgGQoeeXr2is3M_7ViA9FBTho9wPSyjP5UToD3r23FlU6HLpFctr8gSrHJEJn-At4iZT9fgLCsJPImsMd5uXsCzir09V0plmgBNfv4HSCYfeYfWZbPQxVhlLvuVSRwBeC7LVRC7fPCYPbryBpWzVR4Huz3ODIF5NpAEk5TxYE7zwclkhXvCA5yCIL8Or3fkSf27F5scg722WwRoBzpUt9A4y3sCjeBSd_SWqGpzG-6qwYj1jK6-HEesazgJUfLY956OTlC0Qnt4O7ngP7UAovnnQU8TNbZgWVmX7BqZUyMUjev2sZpb8jbg6-59sDfGBrRNEdjz4PxKBYfpkQXURQxzxH6PCnuIQtOpMXSDZ0h5QZTt2xq2f5U0xNnEdvpQeeeNkrmfXSgXUGNIXLorvYdXKeTxnG70gaVtK8HyzCfyIRqNuk1t_2h4OUmBH0k6vl4fBrLABe3-Sb2MKTYxQl0K6jeAOAS7tIRZ-V8QR_7cO82F8aTbSrb7KQe580VcaSvJ8Ghn4oC4aDyB4zsbwErnNLHpc-Qo7db83a1V8Ka1Srzsx-yq2d4cFRmqQGWQcRELtqLszNr5OYAHvJ2pCmilseC9qhbaX6HaQ26o3Q4-_q8QdWaJnS7KyF4-6updf0bib8UTOIRZAY6ZRRyfX4zVlUmpVp-dEUO_A7_DUUIWTxFRpCDqM4Wxyc-iL26coQAGDU06Z7_GueH4z2PDw0zrgGA2vcF01p0cGyJqNdc020y64dwrpciQ9fiAgzhgzUCzHYXoJV6HJ6CZjOrWfv5UinX-zkyQ7YhePRyrcmc0qCLRGozBoPUl9O-050O66mhNXIBZeWZKKIpfMtNVOyJoqftiQPIPNqvDFsUvUqXtzSHnPqPPZTWBoTRuAk9G8Whnqz6q9BMxI3FIJUWeoB2ntSxig1PeuuBuSbdBRUotr0pndwhDKB7SOE4UywGPtHzU__8cX__6tDx_xuQT5zaH2I-w8OZOSMCNcpz08phWEDNdI3eaVVJSoSHqQMKnXunFiN7Ud4qZz4BrHl0azwjUzr86-o8TOAkhPHbbPLZdAo0zMhILdeX9LxkHt6vsdlkiEB_NeXszu_5A_0t1nkXT3bNxePchnxGDrelGFBP-Swrju2UmeEfp_Ng0-yZxKsLR_vPJLWc4UVzUV7BBGS0x-6N5RtEHtRy9AI5TrmIn_P0aicr4KZJ3tz5nnqnfMxgAdtzYUyJpZfhd-PydemWAAaqSQiI1nqCsNRQteqMalX6lpTF6FCYS0HnV7U26ai4OPzKN6zX6-TZx_V1dW_AJJK_UChPFRWJxAFZJXGzXs-vuvrr1ZhP-13PJpAbqY8Optqo9jgflp-VSXBckX0_mtyc7lfWh18H3v6QR6ldV5Vel7nb4ld_tgaAO1rC8xEKtIRHjvZQQCfH6aM4YpixMtebmdN1urT6-Zmw3KfDyQ7ddNqYar3LP0AIGDzwl2qQ-Yu_ItS9aqB-_iU4IzRgruQbEF79bNud35iHIHYuOTTusxqmFvv2m8CvSUuHwDi3t96qKQCavwirS09_wtChQlXv0WgHBdHgvQkMGxc3zKKsNinROkxT8LH4Zhi2IErmGAC3ooIn30yp-eyb0p6qsYiArFAd9eoyNKDaCX8Lp-iqCVf4o5HAvkn6DAQXb3vaT1tYihQuoYrz_uIKEQMB1XFKHxF1C4_ncGRuNwpBkvz6_6WuRTpJuvpFSC6iORZn7wVZpLSuJg4m488dzsGAiiiBnu5GRG_CH73iOsamFBKYK8rSmmtfN9QvTJ4ZJKo4MX2e_HdmFi5Fstq7hQ8gyCl8aXbzrXtH8UZjEvHEIsGz9qkaBtE1SKomnQORd1mREiwO6Lvb_EVwzquIdd0SL4C25sTI7yoZo_XgZMCykK95AGJMti5xC3Am_3f25_uGBE9Pq3gCmHGtk75GAr6CC50G01hab-nZDex0qdm8HRZ3EfXNwXNgMC2VQ5UcpQrMJ5QejEhv3URRDaADCwPsMRLdIvSx-zNcWnbahpXDTUZ1NrZAf-QJNN3jtMqHd2LaMdgmsYZ9HHVgPKiKCAOfOJwMcgecGf0inaKlLUAlrP_F3jNdvj0PmIGeKqkfWjEfkV7W1H3pgyrdTXMxA76Bj7xC7I5kkmeUc4ViF2uRf69tUB5qgByi9OFkMX93nC44oSjcHRGoXqL9vD02CqW1oze9Pz0RLCTrY35qTDoSUohExhN30Xgu8TO0IJytEIr4Q2lKuTWpqRkiNnhbgjlbtRLU3-r1tCrA06egXCmCRfyr0KIORnGcy8BngoHxcV4CBOQvLqpdHDa7dDyrjiVeLz2v6j_ZzH_mrQ1uhPsA8NJiwZLUnFNaDN3vvViu1Y2kDQi1SdbQV-j-_mC4-WCU74sd5ncZQvwc3Xt1VLJwM8zWWSwqIVHTlz7UlPXF5ye4wDWUhlpbr42Dh7nL-443eU7lG7_0Q6SB3lCk5cYKdbbvdd1ytW7jg6N8SsZKUCUCXoDI3NFX0CULASaQpaj4y4_p5pK49GdUyLNMWY5HaQZkm7AXh6ewCxTKIPVh_mXoRdSJkfS9KnOARs8yoxkdlfTkapaiehPRMTvu3bsb4xQJnBKtsfKcWmcAoW3cvJ-kNikHWDjtMKF7oA2KIq62Nggw2FXLz7wDaopw33E9v8lk65hZ_bK9Fs3zhYgKO8c6f6VCV3jY50BTkpSf09gLDiQpUWhxh6erzu_wR1ODhvlha3L7gpKw0usAAAAAAAAAAAAAAAAAAAAABQwZHiIn
```

</details>

*Header:*

```json
{
  "typ": "JWT",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

## Other JWTs

### Refresh token

A refresh token is a **nested JWT**: the signed JWT is encrypted to a key only
this service holds, so a client cannot read it. Only the JWE header is
readable. It is five dot-separated parts, not three. From the password grant
with `offline_access`:

```bash
curl -X POST https://127.0.0.1:38081/oauth2/token \
  -d grant_type=password -d client_id=demo -d username=alice -d password=x \
  -d 'scope=openid profile email offline_access'
```

The outer JWE is `A256KW` in every family, a symmetric algorithm that needs no
post-quantum replacement. The signed JWT inside uses the access token's
algorithm, which only shows as size: 1,433 characters with ES384, 7,365 with
ML-DSA-65-ES384 and 7,159 with ML-DSA-65.

*Encoded (shortened):*

```text
eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiSldUIiwi…fi6E0U81lkxEfMijrQEg
```

*JWE header:*

```json
{
  "alg": "A256KW",
  "enc": "A256GCM",
  "typ": "JWT",
  "cty": "JWT",
  "kid": "sts-rt-secret-YZ3Trct05nKIA0C2"
}
```

### Token exchange (RFC 8693)

The access token above, exchanged for one audienced to another API.
Development mode does not verify the `subject_token`; product mode does.

```bash
curl -X POST https://127.0.0.1:38081/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d client_id=demo -d subject_token=$ACCESS_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=https://api.example.org
```

*Response (tokens shortened):*

```json
{
  "access_token": "eyJhbGciOiJFUzM4NCIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN0cy1lczM4…9oKqsi4OC8du2_9CqyuX",
  "token_type": "Bearer",
  "expires_in": 3600,
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
}
```

*Issued access token payload:*

```json
{
  "groups": [
    "developers"
  ],
  "iss": "https://127.0.0.1:38081",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "aud": "https://api.example.org",
  "client_id": "sts-client-k2AztGZP5HU",
  "typ": "Bearer",
  "jti": "zIbU-KbFOl5GQlCADxX78Q",
  "iat": 1798118989,
  "nbf": 1798118989,
  "exp": 1798122589,
  "status": {
    "status_list": {
      "idx": 2754204,
      "uri": "https://127.0.0.1:38081/status-lists/access-tokens"
    }
  },
  "username": "alice",
  "act": {
    "sub": "sts-client-k2AztGZP5HU",
    "iss": "https://127.0.0.1:38081"
  }
}
```

No `scope` was asked for, so the exchange carried the subject token's
`openid profile` forward. Those are OpenID Connect scopes, which belong to
this service's own UserInfo, so they are not put on a token for another API
(RFC 9068 section 2.2.3). The token therefore carries no scope. The response
leaves the `scope` member out, and no `id_token` comes back
([#156](https://github.com/rcbj/iya-sts/issues/156)). See
[Delegation and impersonation](delegation.html#oauth-20-token-exchange-rfc-8693).

### Introspection response as a JWT (RFC 9701)

Asked for with `Accept: application/token-introspection+jwt`. The caller must
authenticate for this in every mode, so the sample used a confidential client
registered at `/oauth2/register`. The response is signed. It carries no `sub`
or `exp` of its own, so it cannot be replayed as a token (RFC 9701 section 5).

```bash
curl -X POST https://127.0.0.1:38081/oauth2/introspect \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H 'Accept: application/token-introspection+jwt' -d token=$ACCESS_TOKEN
```

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6InRva2VuLWludHJvc3BlY3Rpb24rand0…2ECj95QPkKGKSyLkf_2v
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "token-introspection+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "iss": "https://127.0.0.1:38081",
  "aud": "sts-client-k2AztGZP5HU",
  "iat": 1798118990,
  "token_introspection": {
    "active": true,
    "scope": "openid profile email",
    "client_id": "sts-client-k2AztGZP5HU",
    "username": "alice",
    "token_type": "Bearer",
    "acr": "1",
    "auth_time": 1798118989,
    "exp": 1798122589,
    "iat": 1798118989,
    "nbf": 1798118989,
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
    "aud": "https://127.0.0.1:38081/resource",
    "iss": "https://127.0.0.1:38081",
    "jti": "KTPbJmLwfloPDflJ2Yd8oA"
  }
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 1,015 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 5,463 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,309 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsIng1dSI6Imh0dHBz…q40o0qNB3PpIAXDrXCgQ
```

*Header:*

```json
{
  "typ": "token-introspection+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJ0b2tlbi1pbnRyb3NwZWN0aW9uK2p3dCIsIng1dSI6Imh0dHBz…AAAAAAAAAAAACRAcJSsu
```

*Header:*

```json
{
  "typ": "token-introspection+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### UserInfo response as a JWT

Plain JSON unless the client registered `userinfo_signed_response_alg` (or
an encryption algorithm), in which case `GET /oauth2/userinfo` answers
`application/jwt`. The payload's `typ` is `UserInfo`, and `aud` is the
client. Registered with `{"redirect_uris":[…],"userinfo_signed_response_alg":"ES384"}`
at `/oauth2/register`, token from the password grant with
`scope=openid profile email`:

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6InN0cy1lczM4NC1m…XinxYDx3OqiXJwsLTBlx
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "JWT",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "iss": "https://127.0.0.1:38081",
  "aud": "sts-client-k2AztGZP5HU",
  "typ": "UserInfo",
  "groups": [
    "developers"
  ],
  "name": "alice (mock)",
  "family_name": "Mock",
  "given_name": "alice",
  "preferred_username": "alice",
  "email": "alice@example.com",
  "email_verified": true,
  "middle_name": "Freya",
  "nickname": "Alice Anderson",
  "profile": "https://www.example.com/~alice/profile",
  "picture": "https://www.example.com/~alice/photo.jpg",
  "website": "https://www.example.com/~alice",
  "gender": "male",
  "birthdate": "1967-11-16",
  "zoneinfo": "America/New_York",
  "locale": "en",
  "updated_at": 1798118989,
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "iat": 1798118990
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 1,195 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 5,644 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,490 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJKV1QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9w…7t0PDyuge6K8Poj0KpwA
```

*Header:*

```json
{
  "typ": "JWT",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJKV1QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9w…AAAAAAAAAAAACA4YHSQq
```

*Header:*

```json
{
  "typ": "JWT",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### Back-channel Logout Token

[OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html).
It is POSTed as `logout_token=…` to every relying party with a
`backchannel_logout_uri` on a session that a sign-out, an expiry or a disable
ends. `typ` is `logout+jwt`. It has an `events` member, and no `nonce`, so it
cannot pass as an ID Token. This one went to a client registered with
`backchannel_logout_uri` and `backchannel_logout_session_required`, after a
`POST /logout`.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6ImxvZ291dCtqd3QiLCJraWQiOiJzdHMt…orp8hDTWbxC-u5dR7HzE
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "logout+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "iss": "https://127.0.0.1:38081",
  "aud": "sts-client-o8lAiUSPpBs",
  "iat": 1798118990,
  "exp": 1798119110,
  "jti": "BLm4QXCbaC0pxBV3pamJ0Q",
  "events": {
    "http://schemas.openid.net/event/backchannel-logout": {}
  },
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "sid": "mhvLn44485aEMLGIGRyjqzKa5nwSC4NW"
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 758 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 5,207 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,053 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJsb2dvdXQrand0IiwieDV1IjoiaHR0cHM6Ly8xMjcuMC4wLjE6…JWRgLmaPe6HS3YZbluAQ
```

*Header:*

```json
{
  "typ": "logout+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJsb2dvdXQrand0IiwieDV1IjoiaHR0cHM6Ly8xMjcuMC4wLjE6…ULXcAAAAAAAAChMcIysx
```

*Header:*

```json
{
  "typ": "logout+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### WS-Trust JWT

WS-Trust issues a JWT when the `RequestSecurityToken` asks for
`TokenType` `urn:ietf:params:oauth:token-type:jwt`. It comes back as a
`wsse:BinarySecurityToken`; the whole response is under
[WS-Trust](#ws-trust-rstr-carrying-a-jwt), below. The header carries
`typ: at+jwt` (#476), and `iss` is the realm's OAuth 2.0 issuer, here
`https://127.0.0.1:38081` (#480), which since #523 is also every WS-Trust SAML
assertion's `Issuer`. A requester that is an application is named in
`client_id`, and an ActAs adds `act`; this one is alice
asking for herself with a `UsernameToken`, so it carries neither.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN0cy1lczM4…WBVbTtoFQjCF5gyygHkl
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "at+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "groups": [
    "developers"
  ],
  "iss": "https://127.0.0.1:38081",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "name": "alice",
  "iat": 1798118996,
  "exp": 1798122596,
  "jti": "ovtyqsABwoVdR96fqVcUG8RC",
  "aud": "https://rp.example.org/",
  "amr": [
    "pwd"
  ]
}
```

**This JWT is classical only.** `wstrust.jwtAlgorithm` offers no ML-DSA or
composite algorithm, so there is no hybrid or post-quantum sample. A WS-Trust
client that wants one asks for the
[SAML 2.0 assertion](#ws-trust-rstr-carrying-a-saml-20-assertion) instead.

The status list tokens, the OpenID4VP request object, the Domain Linkage
Credential and the JWT-SVID are JWTs as well. They are under
[Verifiable credentials](#verifiable-credentials-and-status-lists) and
[SPIFFE SVIDs](#spiffe-svids).

### Software statement (RFC 7591 section 2.3)

An administrator issues a signed statement of a publisher's
client metadata. A client then presents it as `software_statement` at
`/oauth2/register`, and the values it fixes win over the ones sent beside it.
`typ` is `software-statement+jwt`.

```bash
curl -X POST https://127.0.0.1:38081/admin-api/applications/issue-software-statement \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"application":"<publisher client_id>","metadata":{"software_id":"acme-mobile-app",
       "software_version":"4.2","client_name":"Acme Mobile",
       "redirect_uris":["com.acme.mobile:/oauth2/cb"],
       "grant_types":["authorization_code","refresh_token"],
       "token_endpoint_auth_method":"none"}}'
```

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6InNvZnR3YXJlLXN0YXRlbWVudCtqd3Qi…DfpSgu17WYpXrnt51j0w
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "software-statement+jwt",
  "kid": "sts-es384-fe73fc1a"
}
```

*Payload:*

```json
{
  "software_id": "acme-mobile-app",
  "software_version": "4.2",
  "client_name": "Acme Mobile",
  "iss": "https://127.0.0.1:38081",
  "sub": "sts-client-k2AztGZP5HU",
  "iat": 1798118990,
  "jti": "6d59mXFzt0vWLIzh1Pn9pA",
  "exp": 1829654990
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 514 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 4,962 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 4,808 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJzb2Z0d2FyZS1zdGF0ZW1lbnQrand0IiwiYWxnIjoiTUwtRFNB…NG_9g5SWrrDHZrZ_8dug
```

*Header:*

```json
{
  "typ": "software-statement+jwt",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJzb2Z0d2FyZS1zdGF0ZW1lbnQrand0IiwiYWxnIjoiTUwtRFNB…8QAAAAAAAAAABxAVGycv
```

*Header:*

```json
{
  "typ": "software-statement+jwt",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### Signed discovery metadata (`signed_metadata`)

`GET /.well-known/openid-configuration` (and
`/.well-known/oauth-authorization-server`) carries every member as plain
JSON and again as `signed_metadata`, a JWT signed with the realm key
([RFC 8414 section 2.1](https://www.rfc-editor.org/rfc/rfc8414#section-2.1)).
When the two differ, a client that verified the JWT uses the signed values.
The payload is the whole document, so only a few members are shown here.
The OpenID4VCI issuer metadata carries a `signed_metadata` of the same kind.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6InN0cy1lczM4NC1m…uhmLCofLsdKkcCr_cx4g
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "JWT",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload (57 members; 8 shown):*

```json
{
  "issuer": "https://127.0.0.1:38081",
  "authorization_endpoint": "https://127.0.0.1:38081/oauth2/authorize",
  "token_endpoint": "https://127.0.0.1:38081/oauth2/token",
  "jwks_uri": "https://127.0.0.1:38081/oauth2/jwks",
  "registration_endpoint": "https://127.0.0.1:38081/oauth2/register",
  "iat": 1798118990,
  "exp": 1798122590,
  "iss": "https://127.0.0.1:38081"
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 10,649 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 15,098 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 14,944 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJKV1QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9w…jM4VGBcb4fNYOYba4pnA
```

*Header:*

```json
{
  "typ": "JWT",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJKV1QiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9w…AAAAAAAAAAAAAgULExwj
```

*Header:*

```json
{
  "typ": "JWT",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### Crypto metadata (`/crypto/metadata.jwt`)

This service's own document of every signing key it
holds, per realm. Each *unit* is a use (JOSE signing per algorithm, XML
signing, SPIFFE, …) with each key generation and its certificate chain. It
is published as JSON, XML, a JWT signed with the realm key, and XML with an
enveloped signature. The JWT is about 420,000 characters; one unit is shown here, with
its long values shortened.

*Header:*

```json
{
  "alg": "ES384",
  "typ": "JWT",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload (shortened):*

```json
{
  "specVersion": 1,
  "issuer": "https://127.0.0.1:38081",
  "realm": "default",
  "generatedAt": "2026-12-24T13:29:55.624Z",
  "rotation": {
    "scheduled": false,
    "intervalDays": 90,
    "retiredKeyGraceDays": 0,
    "why": "this is a development-mode service, whose keys are made anew at every start and are not rotated"
  },
  "units": [
    {
      "unit": "jose:RS256",
      "useCase": "jose",
      "alg": "RS256",
      "crv": null,
      "kind": "rsa",
      "purposes": [
        "access_token",
        "id_token",
        "refresh_token",
        "logout_token",
        "…"
      ],
      "lastRotated": null,
      "keys": [
        {
          "kid": "sts-c5870c9b381f",
          "state": "current",
          "jwk": {
            "kty": "RSA",
            "n": "v_msXhdKqCM_g_1c2rTzd_H3c4DGU3vR7aBoTRDz…",
            "e": "AQAB",
            "kid": "sts-c5870c9b381f",
            "use": "sig"
          },
          "certificate": {
            "x5c": [
              "MIID5DCCA2mgAwIBAgIQKV0t6SB5ggYyIBYybj/F…",
              "MIIDajCCAvCgAwIBAgIQYi8KgWO8gzaEBoTBody1…",
              "MIIDQTCCAsegAwIBAgIQZA4QD9RTYYakY9uB0Rqf…",
              "MIIB9zCCAXygAwIBAgIQIo5uzjJAhoJfszGrxYW0…"
            ],
            "subject": "CN=JOSE signing (RS256), O=iya-sts",
            "issuer": "CN=iya-sts JOSE Signing CA (default), O=iya-sts",
            "serialNumber": "295D2DE920798206322016326E3FC528",
            "notBefore": "2026-12-24T13:29:43.000Z",
            "notAfter": "2027-12-24T13:29:43.000Z",
            "sha256Fingerprint": "6e32ec12f81c92cd477d4f01a1736db9e92942a624d14b2ec27a2f54521d5821",
            "selfSigned": false,
            "crl": [
              "http://localhost:8082/pki/crl/default/jose.crl",
              "ldap://localhost:389/cn=jose,ou=crl,dc=example,dc=com?certificateRevocationList;binary"
            ],
            "ocsp": "http://localhost:8082/pki/ocsp/default/jose",
            "caIssuers": "http://localhost:8082/pki/ca/default/jose.cer"
          }
        },
        {
          "kid": "sts-7d8167caf111",
          "state": "next",
          "createdAt": "2026-12-24T13:29:43.818Z",
          "retiredAt": null,
          "retiredUntil": null,
          "jwk": {
            "kty": "RSA",
            "n": "oEfLOkI9aq2NQt5trj2n74ewIQFymNSMzz28eXUx…",
            "e": "AQAB",
            "kid": "sts-7d8167caf111",
            "use": "sig",
            "alg": "RS256"
          },
          "certificate": {
            "x5c": [
              "MIID4zCCA2mgAwIBAgIQbBdMPxXM6uxyFz8rjSKH…",
              "MIIDajCCAvCgAwIBAgIQYi8KgWO8gzaEBoTBody1…",
              "MIIDQTCCAsegAwIBAgIQZA4QD9RTYYakY9uB0Rqf…",
              "MIIB9zCCAXygAwIBAgIQIo5uzjJAhoJfszGrxYW0…"
            ],
            "subject": "CN=JOSE signing (RS256), O=iya-sts",
            "issuer": "CN=iya-sts JOSE Signing CA (default), O=iya-sts",
            "serialNumber": "6C174C3F15CCEAEC72173F2B8D2287E2",
            "notBefore": "2026-12-24T13:29:45.000Z",
            "notAfter": "2027-12-24T13:29:45.000Z",
            "sha256Fingerprint": "c0595f6e2a2952b66563d0d56018943e4d4bd511e61e54aeb585879627cfb5e0",
            "selfSigned": false,
            "crl": [
              "http://localhost:8082/pki/crl/default/jose.crl",
              "ldap://localhost:389/cn=jose,ou=crl,dc=example,dc=com?certificateRevocationList;binary"
            ],
            "ocsp": "http://localhost:8082/pki/ocsp/default/jose",
            "caIssuers": "http://localhost:8082/pki/ca/default/jose.cer"
          }
        }
      ]
    }
  ],
  "algorithms": {
    "jose": {
      "signing": [
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "…"
      ],
      "default": "RS256",
      "signedMetadata": "ES384",
      "encryption": {
        "alg": [
          "RSA-OAEP-256",
          "RSA-OAEP",
          "ECDH-ES",
          "ECDH-ES+A128KW",
          "…"
        ],
        "enc": [
          "A128GCM",
          "A192GCM",
          "A256GCM",
          "A128CBC-HS256",
          "A192CBC-HS384",
          "A256CBC-HS512"
        ]
      }
    },
    "xml": {
      "signing": [
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
        "…"
      ],
      "default": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    },
    "cose": {
      "signing": [
        "-50",
        "-49",
        "-48",
        "-36",
        "…"
      ],
      "accepted": [
        "-50",
        "-49",
        "-48",
        "-57",
        "…"
      ]
    },
    "dataIntegrity": {
      "signing": [
        "mldsa44-jcs-2024",
        "slhdsa128-jcs-2024",
        "ecdsa-rdfc-2019",
        "ecdsa-jcs-2019",
        "…"
      ],
      "accepted": [
        "mldsa44-jcs-2024",
        "slhdsa128-jcs-2024",
        "ecdsa-rdfc-2019",
        "ecdsa-jcs-2019",
        "…"
      ]
    },
    "x509": {
      "signing": [],
      "accepted": [
        "ml-dsa-87",
        "ml-dsa-65",
        "ml-dsa-44",
        "slh-dsa-shake-256f",
        "…"
      ]
    },
    "httpsig": {
      "signing": [],
      "accepted": [
        "ML-DSA-87",
        "ML-DSA-65",
        "ML-DSA-44",
        "SLH-DSA-SHAKE-128s",
        "…"
      ]
    },
    "webauthn": {
      "offered": [
        "ML-DSA-87",
        "ML-DSA-65",
        "ML-DSA-44",
        "ES384",
        "EdDSA",
        "ES256",
        "RS256"
      ]
    },
    "tls": {
      "signatureAlgorithms": [
        "mldsa65",
        "mldsa87",
        "mldsa44",
        "ecdsa_secp256r1_sha256",
        "…"
      ]
    }
  },
  "links": {
    "jwks_uri": "https://127.0.0.1:38081/oauth2/jwks",
    "openid_configuration": "https://127.0.0.1:38081/.well-known/openid-configuration",
    "saml2_metadata": "https://127.0.0.1:38081/saml2/metadata",
    "wsfed_metadata": "https://127.0.0.1:38081/FederationMetadata/2007-06/FederationMetadata.xml",
    "json": "https://127.0.0.1:38081/crypto/metadata.json",
    "xml": "https://127.0.0.1:38081/crypto/metadata.xml",
    "signed_json": "https://127.0.0.1:38081/crypto/metadata.jwt",
    "signed_xml": "https://127.0.0.1:38081/crypto/metadata.signed.xml",
    "schema": "https://127.0.0.1:38081/crypto/metadata.xsd"
  },
  "sub": "https://127.0.0.1:38081",
  "iss": "https://127.0.0.1:38081",
  "iat": 1798118995,
  "exp": 1798122595
}
```
The document is signed in the algorithm of `pki.policyExportAlgorithm`, which
takes all three families. Its size hardly moves (419,236, 423,710 and 423,542
characters), because what fills it is the certificates of every key.

## SAML 2.0 assertion

A Web Browser SSO `Response` over the HTTP-POST binding, answering an
unsigned `AuthnRequest` from `https://sp.example.org`, which development mode
serves without registration. The request was sent over the HTTP-Redirect
binding:

```xml
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_docs1" Version="2.0"
    IssueInstant="…" Destination="https://127.0.0.1:38081/saml2/sso"
    AssertionConsumerServiceURL="https://sp.example.org/saml/acs"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>https://sp.example.org</saml:Issuer>
</samlp:AuthnRequest>
```

The response is the base64 `SAMLResponse` field of the auto-posting form.
Both the `Response` and the `Assertion` are signed (RSA-SHA256 here, exclusive
C14N). The `KeyInfo` certificate is issued by the realm's *XML signing* CA.

```xml
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_9547edde2317ba8b17a754f58a9d2f77" Version="2.0" IssueInstant="2026-12-24T13:29:55.860Z" Destination="https://sp.example.org/saml/acs" InResponseTo="_e531672e62732e6f">
  <saml:Issuer>https://127.0.0.1:38081</saml:Issuer>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#_9547edde2317ba8b17a754f58a9d2f77">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>H81e4pEh7mStu389GNkGhrE8H/Gx2nOs6P1cHVtg/04=</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>RkxOU19kR2SUbxvHtzKAQB9C…</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
        <!-- and the rest of its chain -->
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_cd38c88bc93a682c5cf3393ade3789eb" Version="2.0" IssueInstant="2026-12-24T13:29:55.846Z">
    <saml:Issuer>https://127.0.0.1:38081</saml:Issuer>
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#_cd38c88bc93a682c5cf3393ade3789eb">
          <ds:Transforms>
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          </ds:Transforms>
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <ds:DigestValue>i35PyTejADbKgKmAFyi0A3EdshuGYvyYp0KJR3yZ5DU=</ds:DigestValue>
        </ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue>eDrqFl+NvHAvvUiWWK2r1ldB…</ds:SignatureValue>
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </ds:Signature>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="2026-12-24T14:29:55.846Z" Recipient="https://sp.example.org/saml/acs" InResponseTo="_e531672e62732e6f"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="2026-12-24T13:29:55.846Z" NotOnOrAfter="2026-12-24T14:29:55.846Z">
      <saml:AudienceRestriction>
        <saml:Audience>https://sp.example.org</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="2026-12-24T13:29:55.000Z" SessionIndex="PlI-ud8SH_R-p6bEkjAF9twVJ7e8vQ7p">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>Mock</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="uid" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="mail" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="givenName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="sn" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>Mock</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="displayName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>alice (mock)</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.1" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="uid">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.3" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="mail">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="urn:oid:2.5.4.42" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="givenName">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="urn:oid:2.5.4.4" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="sn">
        <saml:AttributeValue>Mock</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="urn:oid:2.16.840.1.113730.3.1.241" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="displayName">
        <saml:AttributeValue>alice (mock)</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="groups">
        <saml:AttributeValue>developers</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
```

* The `Issuer` is the realm's OAuth 2.0 issuer, `https://127.0.0.1:38081`:
  the same string as every JWT's `iss`, and the same for every service
  provider and every protocol (#523).
* `SessionIndex` is the session's `sid`, the claim of that name in an ID Token
  from the same session.
* `NameID` is the user name in the `unspecified` format by default. A
  `NameIDPolicy` or `saml2.nameIdFormat` picks another format; see
  [SAML 2.0 Web Browser SSO](saml2-sso.md).

<!-- algorithms -->

**The same document in three algorithms:**

| | `SignatureMethod` | Signature | Whole document |
|---|---|---|---|
| Classical | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | 256 bytes | 18,571 characters |
| Hybrid | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384` | 3,412 bytes | 22,941 characters |
| Post-quantum | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | 3,309 bytes | 22,437 characters |

*Hybrid, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384"/>
    <ds:Reference URI="#_4dcfc75f768e0bbb66a6877f88dc25f2">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>
      <ds:DigestValue>bnge9lddCRReeDAoOEaC+nPJH43eNhTT9UReU2vN14FR+RYNROhUej8LPWhbtoJkj0iezPJwOBi61IZXXrSxYw==</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>zz9SYQMJtODM9VzBrf4p0oTc…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIK1jCCCl2gAwIBAgIQLfUH…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

*Post-quantum, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/>
    <ds:Reference URI="#_aef674489b411d25cf92ab8947bafa8e">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
      <ds:DigestValue>9ACNUviiM1npzvWVyNHHMDWc8A4H8TBdydFS8Ja6g0zwzGsCJg+Ry2HOM5mjJ+ln</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>XNZPmEB+Jpqr1AXDH9brgbEB…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIKkzCCChqgAwIBAgIQRhFo…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

<!-- /algorithms -->

### SAML 2.0 artifact

*Earlier capture (see the note at the top).*

The same request with `ProtocolBinding` set to the HTTP-Artifact binding
sends the browser back with a `SAMLart` instead of the response:

```text
https://sp.example.org/saml/acs?SAMLart=AAQAACBhc4ptUDDbnVGcHCo8LG8IUsL1kwcPvkPKcNam%2FbRZcT01jmx9Pz0%3D
```

Decoded, it is the 44 bytes of SAML 2.0 Bindings section 3.6.4:

| Bytes | Value | Meaning |
|---|---|---|
| 0–1 | `0004` | TypeCode 4 |
| 2–3 | `0000` | EndpointIndex of the artifact resolution service |
| 4–23 | `2061738a6d5030db9d519c1c2a3c2c6f0852c2f5` | SourceID: SHA-1 of the entityID `https://127.0.0.1:38081`, the realm's issuer |
| 24–43 | `93070fbe43ca70d6a6fdb459713d358e6c7d3f3d` | MessageHandle: random, one use |

The service provider exchanges it with a SOAP `ArtifactResolve` at
`POST /saml2/ars` (or its own `POST /saml2/ars/{sp}`) and receives a signed `ArtifactResponse` wrapping the
`Response` shown above. Resolving an artifact destroys it, so a second
resolve gets nothing.

### SAML 2.0 ArtifactResponse

*Earlier capture (see the note at the top).*

The service provider resolves the artifact above over the SOAP
binding at its own resolver, `POST /saml2/ars/{sp}`:

```xml
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
  <samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
      xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_docsres2" Version="2.0"
      IssueInstant="…" Destination="https://127.0.0.1:38081/saml2/ars/app-aaf6073df227">
    <saml:Issuer>https://sp.example.org</saml:Issuer>
    <samlp:Artifact>AAQAACBhc4ptUDDbnVGcHCo8LG8IUsL1kwcPvkPKcNam/bRZcT01jmx9Pz0=</samlp:Artifact>
  </samlp:ArtifactResolve>
</soap:Body></soap:Envelope>
```

The `ArtifactResponse` itself is unsigned on purpose: what the service
provider verifies is the signed `Response` inside it, and the back channel
is protected by TLS. The inner signatures are shortened to one line.
Since #523 the artifact's SourceID is the realm's one issuer, so the unscoped
`/saml2/ars` would answer it the same way, under the same `Issuer`; a resolver
answers an artifact whose SourceID names another entity with an empty
response and leaves it unspent ([#160](https://github.com/rcbj/iya-sts/issues/160)).

```xml
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_be7e1cdf1d194a76a4fe6d2a7307c5c3" Version="2.0" IssueInstant="2026-10-08T17:13:45.459Z" InResponseTo="_docsres2">
      <saml:Issuer>https://127.0.0.1:38081</saml:Issuer>
      <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
      </samlp:Status>
      <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_93b9a3597cbcc0ff6d1771049d83ad0e" Version="2.0" IssueInstant="2026-10-08T17:13:45.410Z" Destination="https://sp.example.org/saml/acs" InResponseTo="_docs2">
        <saml:Issuer>https://127.0.0.1:38081</saml:Issuer>
        <ds:Signature>…enveloped signature, as in the SAML 2.0 sample…</ds:Signature>
        <samlp:Status>
          <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
        </samlp:Status>
        <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_2165e1a28b7ffa3075e124c044a1af01" Version="2.0" IssueInstant="2026-10-08T17:13:45.369Z">
          <saml:Issuer>https://127.0.0.1:38081</saml:Issuer>
          <ds:Signature>…enveloped signature, as in the SAML 2.0 sample…</ds:Signature>
          <saml:Subject>
            <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameID>
            <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
              <saml:SubjectConfirmationData NotOnOrAfter="2026-10-08T18:13:45.369Z" Recipient="https://sp.example.org/saml/acs" InResponseTo="_docs2"/>
            </saml:SubjectConfirmation>
          </saml:Subject>
          <saml:Conditions NotBefore="2026-10-08T17:13:45.369Z" NotOnOrAfter="2026-10-08T18:13:45.369Z">
            <saml:AudienceRestriction>
              <saml:Audience>https://sp.example.org</saml:Audience>
            </saml:AudienceRestriction>
          </saml:Conditions>
          <saml:AuthnStatement AuthnInstant="2026-10-08T17:13:45.000Z" SessionIndex="C2We9vXNpd0f7f2NJ_Q7TUy-OS9AFZZT">
            <saml:AuthnContext>
              <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
            </saml:AuthnContext>
          </saml:AuthnStatement>
          <saml:AttributeStatement>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
              <saml:AttributeValue>alice</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
              <saml:AttributeValue>alice</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
              <saml:AttributeValue>Mock</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
              <saml:AttributeValue>alice@example.com</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
              <saml:AttributeValue>urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="uid" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
              <saml:AttributeValue>alice</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="mail" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
              <saml:AttributeValue>alice@example.com</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="givenName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
              <saml:AttributeValue>alice</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="sn" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
              <saml:AttributeValue>Mock</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="displayName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
              <saml:AttributeValue>alice (mock)</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.1" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="uid">
              <saml:AttributeValue>alice</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.3" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="mail">
              <saml:AttributeValue>alice@example.com</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="urn:oid:2.5.4.42" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="givenName">
              <saml:AttributeValue>alice</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="urn:oid:2.5.4.4" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="sn">
              <saml:AttributeValue>Mock</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="urn:oid:2.16.840.1.113730.3.1.241" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" FriendlyName="displayName">
              <saml:AttributeValue>alice (mock)</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="groups">
              <saml:AttributeValue>developers</saml:AttributeValue>
            </saml:Attribute>
          </saml:AttributeStatement>
        </saml:Assertion>
      </samlp:Response>
    </samlp:ArtifactResponse>
  </soap:Body>
</soap:Envelope>
```

### SAML 2.0 identity provider metadata

`GET /saml2/metadata`: the realm's `EntityDescriptor`, signed (the signature
comes first, as the metadata schema requires). Its `entityID` is the realm's
OAuth 2.0 issuer, and it describes SAML 2.0 and SAML 1.1 together — one entity,
one document (#523): SAML 2.0's artifact resolver at index 0, SAML 1.1's
responder at index 1 on its own SOAP binding. `/saml11/metadata` serves the same
document, and `/saml2/metadata/{sp}` the same with that service provider's
endpoints. `/FederationMetadata/2007-06/FederationMetadata.xml` is the same
entity with WS-Federation's `fed:SecurityTokenServiceType` `RoleDescriptor`
added (#524), which a SAML-only validator cannot resolve and is left out of
this view.

```xml
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_1b226df974606c874f48fc16cad2b52a" entityID="https://127.0.0.1:38081">
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#_1b226df974606c874f48fc16cad2b52a">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>PNTi6qNcB4vq4wmEj1atYgOdlu2LArEJnGEJU8eAVxA=</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>GffILzXD0njVNZ0wb3rZkhnZ…</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
        <!-- and the rest of its chain -->
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
  <md:Extensions>
    <cm:CryptoMetadataLocation xmlns:cm="urn:iya:sts:crypto-metadata:1">https://127.0.0.1:38081/crypto/metadata.xml</cm:CryptoMetadataLocation>
    <alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>
    <alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
    <alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
    <alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-512"/>
    <alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-384"/>
    <alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-256"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2007/05/xmldsig-more#rsa-pss"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256"/>
    <alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="http://www.w3.org/2009/xmldsig11#dsa-sha256"/>
  </md:Extensions>
  <md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol urn:oasis:names:tc:SAML:1.1:protocol urn:mace:shibboleth:1.0">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQZguf…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIIFTDCCA7agAwIBAgIQCNdL…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://127.0.0.1:38081/saml2/ars" index="0" isDefault="true"/>
    <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:1.0:bindings:SOAP-binding" Location="https://127.0.0.1:38081/saml11/responder" index="1"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://127.0.0.1:38081/saml2/slo"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://127.0.0.1:38081/saml2/slo"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign" Location="https://127.0.0.1:38081/saml2/slo"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:entity</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://127.0.0.1:38081/saml2/sso"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://127.0.0.1:38081/saml2/sso"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign" Location="https://127.0.0.1:38081/saml2/sso"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:1.0:profiles:browser-post" Location="https://127.0.0.1:38081/saml11/sso"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:1.0:profiles:artifact-01" Location="https://127.0.0.1:38081/saml11/sso"/>
    <md:SingleSignOnService Binding="urn:mace:shibboleth:1.0:profiles:AuthnRequest" Location="https://127.0.0.1:38081/saml11/sso"/>
  </md:IDPSSODescriptor>
  <md:AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol urn:oasis:names:tc:SAML:1.1:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQZguf…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>MIIFTDCCA7agAwIBAgIQCNdL…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://127.0.0.1:38081/saml2/aa"/>
    <md:AttributeService Binding="urn:oasis:names:tc:SAML:1.0:bindings:SOAP-binding" Location="https://127.0.0.1:38081/saml11/responder"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:entity</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName</md:NameIDFormat>
  </md:AttributeAuthorityDescriptor>
  <md:Organization>
    <md:OrganizationName xml:lang="en">sts</md:OrganizationName>
    <md:OrganizationDisplayName xml:lang="en">Security token service</md:OrganizationDisplayName>
    <md:OrganizationURL xml:lang="en">https://127.0.0.1:38081/</md:OrganizationURL>
  </md:Organization>
</md:EntityDescriptor>
```

The metadata grows by more than its signature, because it also publishes the
signing certificates. Turning on a hybrid or post-quantum signer adds
certificates, and those hold and are signed with larger keys.

<!-- algorithms -->

**The same document in three algorithms:**

| | `SignatureMethod` | Signature | Whole document |
|---|---|---|---|
| Classical | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | 256 bytes | 61,164 characters |
| Hybrid | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384` | 3,413 bytes | 84,952 characters |
| Post-quantum | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | 3,309 bytes | 210,125 characters |

*Hybrid, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384"/>
    <ds:Reference URI="#_7926d5801dcc97bf916bf5ec30ed0101">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>
      <ds:DigestValue>8MiCU4Va7lb+pQezyipKOiXVZMajUdrRgpY5H0SEplElVbKD0649r5pgLrPi96hXUv+e1TkoDhRMS3YVUY1opw==</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>h+zijwYyaZtVmJKOBn/YzrDv…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIK1jCCCl2gAwIBAgIQLfUH…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

*Post-quantum, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/>
    <ds:Reference URI="#_eaec654694cc829dbd3e3c18a50302b2">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
      <ds:DigestValue>eBIDUkeAtNRwKRe35EEsvGNaDsM9b5KniFxineUudkc7JDgUCGkxpBTWGUQfXIpT</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>tmA//WWcPfItkEkoGulsh1Xn…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIKkzCCChqgAwIBAgIQRhFo…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

<!-- /algorithms -->

## SAML 1.1 assertion

The SAML 1.1 Browser/POST profile, started at the inter-site transfer service
with Shibboleth's request parameters:

```text
GET https://127.0.0.1:38081/saml11/sso?TARGET=https://sp11.example.org/app&shire=https://sp11.example.org/saml11/acs&providerId=https://sp11.example.org
```

SAML 1.1 puts the `Issuer` on the assertion as an attribute; it is the
realm's OAuth 2.0 issuer, the same providerID as every relying party's
(#523), and so is each `NameQualifier`. The subject appears once per
statement. Attributes are named by `AttributeName` and
`AttributeNamespace` rather than a URI. The two signatures are the same shape
as SAML 2.0's, so they are shortened to one line here.

```xml
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:1.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" ResponseID="_ed5d0ac657503cd07df6668d51657425" MajorVersion="1" MinorVersion="1" IssueInstant="2026-12-24T13:29:55.904Z" Recipient="https://sp11.example.org/saml11/acs">
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#_ed5d0ac657503cd07df6668d51657425">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>m+XX7nqGUjE1Cc1PtF15Yf8EBhaUYBv+yEHhvvWs1dw=</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>BZEIzwpr/zS02cDWMEOfFC/4…</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
        <!-- and the rest of its chain -->
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
  <samlp:Status>
    <samlp:StatusCode Value="samlp:Success"/>
  </samlp:Status>
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" MajorVersion="1" MinorVersion="1" AssertionID="_de224e47d5aefb4b1c689ade8d8ce348" Issuer="https://127.0.0.1:38081" IssueInstant="2026-12-24T13:29:55.894Z">
    <saml:Conditions NotBefore="2026-12-24T13:29:55.894Z" NotOnOrAfter="2026-12-24T14:29:55.894Z">
      <saml:AudienceRestrictionCondition>
        <saml:Audience>https://sp11.example.org</saml:Audience>
      </saml:AudienceRestrictionCondition>
    </saml:Conditions>
    <saml:AuthenticationStatement AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:password" AuthenticationInstant="2026-12-24T13:29:55.000Z">
      <saml:Subject>
        <saml:NameIdentifier NameQualifier="https://127.0.0.1:38081" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameIdentifier>
        <saml:SubjectConfirmation>
          <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>
        </saml:SubjectConfirmation>
      </saml:Subject>
      <saml:SubjectLocality IPAddress="172.17.0.1"/>
    </saml:AuthenticationStatement>
    <saml:AttributeStatement>
      <saml:Subject>
        <saml:NameIdentifier NameQualifier="https://127.0.0.1:38081" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameIdentifier>
        <saml:SubjectConfirmation>
          <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>
        </saml:SubjectConfirmation>
      </saml:Subject>
      <saml:Attribute AttributeName="name" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="givenname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="surname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>Mock</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="emailaddress" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="nameidentifier" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="upn" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="authenticationmethod" AttributeNamespace="http://schemas.microsoft.com/ws/2008/06/identity/claims">
        <saml:AttributeValue>urn:oasis:names:tc:SAML:1.0:am:password</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="authenticationinstant" AttributeNamespace="http://schemas.microsoft.com/ws/2008/06/identity/claims">
        <saml:AttributeValue>2026-12-24T13:29:55.000Z</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="urn:mace:dir:attribute-def:uid" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="urn:mace:dir:attribute-def:mail" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
        <saml:AttributeValue>alice@example.com</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="urn:mace:dir:attribute-def:givenName" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
        <saml:AttributeValue>alice</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="urn:mace:dir:attribute-def:sn" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
        <saml:AttributeValue>Mock</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="urn:mace:dir:attribute-def:displayName" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
        <saml:AttributeValue>alice (mock)</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute AttributeName="groups" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
        <saml:AttributeValue>developers</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#_de224e47d5aefb4b1c689ade8d8ce348">
          <ds:Transforms>
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          </ds:Transforms>
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <ds:DigestValue>pefYthveH8K7QXRAu8Hsm7RywcBTqVmDVAMSO20QR9s=</ds:DigestValue>
        </ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue>E3XgM9DGQ3iJctyXH9ni38g/…</ds:SignatureValue>
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
          <!-- and the rest of its chain -->
        </ds:X509Data>
      </ds:KeyInfo>
    </ds:Signature>
  </saml:Assertion>
</samlp:Response>
```

<!-- algorithms -->

**The same document in three algorithms:**

| | `SignatureMethod` | Signature | Whole document |
|---|---|---|---|
| Classical | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | 256 bytes | 18,479 characters |
| Hybrid | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384` | 3,412 bytes | 22,849 characters |
| Post-quantum | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | 3,309 bytes | 22,345 characters |

*Hybrid, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384"/>
    <ds:Reference URI="#_031fe89d5f7a2dd29c792b51037d441f">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>
      <ds:DigestValue>4yVhSZWoTUzqX0size4zlF3kh5FeBlS7L4XCKtVRVOH2oKLt9O07qZ0snW4jXmkRtmm4cOjJ9r8RBHPBHPoW4A==</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>GrGr2NuBxDtfr/QHVVaySSm2…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIK1jCCCl2gAwIBAgIQLfUH…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

*Post-quantum, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/>
    <ds:Reference URI="#_f1fdc22c64135b40fed08a46078fcd16">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
      <ds:DigestValue>22UkLRNJWmPUIbyLQcZ11D6IUijJrz8bwBULLGnhNhaoESLWeQ5EFWi2p6wAVLey</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>2hLooJQWY9Tb35U52gO7aXq/…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIKkzCCChqgAwIBAgIQRhFo…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

<!-- /algorithms -->

### SAML 1.1 artifact

*Earlier capture (see the note at the top).*

A `shire` registered on the `artifact-01` binding selects
Browser/Artifact. The browser comes back to the
`shire` with `SAMLart` and `TARGET`:

```text
https://sp11.example.org/saml11/acs?SAMLart=AAEgYXOKbVAw251RnBwqPCxvCFLC9aNYI/wNmzJYBS7QLUgN92d1peX/&TARGET=https://sp11.example.org/app
```

A SAML 1.1 type 0x0001 artifact is 42 bytes:

| Bytes | Value | Meaning |
|---|---|---|
| 0–1 | `0001` | TypeCode 1 |
| 2–21 | `2061738a6d5030db9d519c1c2a3c2c6f0852c2f5` | SourceID: SHA-1 of the providerID `https://127.0.0.1:38081`, the realm's issuer — the same SourceID as a SAML 2.0 artifact's |
| 22–41 | `a35823fc0d9b3258052ed02d480df76775a5e5ff` | AssertionHandle: random, one use |

The relying party resolves it with a SOAP `samlp:Request` at
`POST /saml11/responder`:

```xml
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
  <samlp:Request xmlns:samlp="urn:oasis:names:tc:SAML:1.0:protocol" MajorVersion="1"
      MinorVersion="1" RequestID="_docsreq1" IssueInstant="…">
    <samlp:AssertionArtifact>AAEgYXOKbVAw251RnBwqPCxvCFLC9aNYI/wNmzJYBS7QLUgN92d1peX/</samlp:AssertionArtifact>
  </samlp:Request>
</soap:Body></soap:Envelope>
```

The answer is a signed `samlp:Response` whose assertion is built when it is
resolved. Its subject confirmation is `cm:artifact`, not `cm:bearer`:

```xml
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:1.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" ResponseID="_501b5e660dd02b6e210c1ebd0999d1af" MajorVersion="1" MinorVersion="1" IssueInstant="2026-10-08T17:14:27.350Z" Recipient="https://sp11.example.org" InResponseTo="_docsreq1">
      <ds:Signature>…enveloped signature, as in the SAML 2.0 sample…</ds:Signature>
      <samlp:Status>
        <samlp:StatusCode Value="samlp:Success"/>
      </samlp:Status>
      <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" MajorVersion="1" MinorVersion="1" AssertionID="_764b0343511a5871224e443b195c7e8c" Issuer="https://127.0.0.1:38081" IssueInstant="2026-10-08T17:14:27.282Z">
        <saml:Conditions NotBefore="2026-10-08T17:14:27.282Z" NotOnOrAfter="2026-10-08T18:14:27.282Z">
          <saml:AudienceRestrictionCondition>
            <saml:Audience>https://sp11.example.org</saml:Audience>
          </saml:AudienceRestrictionCondition>
        </saml:Conditions>
        <saml:AuthenticationStatement AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:password" AuthenticationInstant="2026-10-08T17:14:27.000Z">
          <saml:Subject>
            <saml:NameIdentifier NameQualifier="https://127.0.0.1:38081" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameIdentifier>
            <saml:SubjectConfirmation>
              <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:artifact</saml:ConfirmationMethod>
            </saml:SubjectConfirmation>
          </saml:Subject>
          <saml:SubjectLocality IPAddress="172.17.0.1"/>
        </saml:AuthenticationStatement>
        <saml:AttributeStatement>
          <saml:Subject>
            <saml:NameIdentifier NameQualifier="https://127.0.0.1:38081" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameIdentifier>
            <saml:SubjectConfirmation>
              <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:artifact</saml:ConfirmationMethod>
            </saml:SubjectConfirmation>
          </saml:Subject>
          <saml:Attribute AttributeName="name" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>alice</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="givenname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>alice</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="surname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>Mock</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="emailaddress" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>alice@example.com</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="nameidentifier" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="upn" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>alice@example.com</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="authenticationmethod" AttributeNamespace="http://schemas.microsoft.com/ws/2008/06/identity/claims">
            <saml:AttributeValue>urn:oasis:names:tc:SAML:1.0:am:password</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="authenticationinstant" AttributeNamespace="http://schemas.microsoft.com/ws/2008/06/identity/claims">
            <saml:AttributeValue>2026-10-08T17:14:27.000Z</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="urn:mace:dir:attribute-def:uid" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
            <saml:AttributeValue>alice</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="urn:mace:dir:attribute-def:mail" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
            <saml:AttributeValue>alice@example.com</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="urn:mace:dir:attribute-def:givenName" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
            <saml:AttributeValue>alice</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="urn:mace:dir:attribute-def:sn" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
            <saml:AttributeValue>Mock</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="urn:mace:dir:attribute-def:displayName" AttributeNamespace="urn:mace:shibboleth:1.0:attributeNamespace:uri">
            <saml:AttributeValue>alice (mock)</saml:AttributeValue>
          </saml:Attribute>
          <saml:Attribute AttributeName="groups" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
            <saml:AttributeValue>developers</saml:AttributeValue>
          </saml:Attribute>
        </saml:AttributeStatement>
        <ds:Signature>…enveloped signature, as in the SAML 2.0 sample…</ds:Signature>
      </saml:Assertion>
    </samlp:Response>
  </soap:Body>
</soap:Envelope>
```

## WS-Federation and WS-Trust responses

### WS-Federation sign-in response

The passive requestor profile answers `wa=wsignin1.0` with a form that posts
`wresult`, a `RequestSecurityTokenResponse` carrying a signed SAML 1.1
assertion (the same builder as [SAML 1.1](#saml-11-assertion)). Its `Issuer`
is the realm's OAuth 2.0 issuer, the `entityID` of
`/FederationMetadata/2007-06/FederationMetadata.xml` — the realm's SAML
metadata with WS-Federation's `fed:SecurityTokenServiceType` role added
(#523, #524):

```text
GET https://127.0.0.1:38081/wsfed?wa=wsignin1.0&wtrealm=urn:rp:docs&wreply=https://rp.example.org/wsfed&wctx=docs
```

```xml
<t:RequestSecurityTokenResponse xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust">
  <t:Lifetime>
    <wsu:Created xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">2026-12-24T13:29:55.946Z</wsu:Created>
    <wsu:Expires xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">2026-12-24T14:29:55.946Z</wsu:Expires>
  </t:Lifetime>
  <wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy">
    <wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/08/addressing">
      <wsa:Address>https://rp.example.org/</wsa:Address>
    </wsa:EndpointReference>
  </wsp:AppliesTo>
  <t:RequestedSecurityToken>
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" MajorVersion="1" MinorVersion="1" AssertionID="_0ee832583a37fb7ce846ed2a2cee87b1" Issuer="https://127.0.0.1:38081" IssueInstant="2026-12-24T13:29:55.939Z">
      <saml:Conditions NotBefore="2026-12-24T13:29:55.939Z" NotOnOrAfter="2026-12-24T14:29:55.939Z">
        <saml:AudienceRestrictionCondition>
          <saml:Audience>https://rp.example.org/</saml:Audience>
        </saml:AudienceRestrictionCondition>
      </saml:Conditions>
      <saml:AuthenticationStatement AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:password" AuthenticationInstant="2026-12-24T13:29:55.000Z">
        <saml:Subject>
          <saml:NameIdentifier Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameIdentifier>
          <saml:SubjectConfirmation>
            <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>
          </saml:SubjectConfirmation>
        </saml:Subject>
      </saml:AuthenticationStatement>
      <saml:AttributeStatement>
        <saml:Subject>
          <saml:NameIdentifier Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameIdentifier>
          <saml:SubjectConfirmation>
            <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>
          </saml:SubjectConfirmation>
        </saml:Subject>
        <saml:Attribute AttributeName="nameidentifier" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="name" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>alice</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="givenname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>alice</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="surname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>Mock</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="emailaddress" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>alice@example.com</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="upn" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>alice@example.com</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="authenticationmethod" AttributeNamespace="http://schemas.microsoft.com/ws/2008/06/identity/claims">
          <saml:AttributeValue>urn:oasis:names:tc:SAML:1.0:am:password</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="authenticationinstant" AttributeNamespace="http://schemas.microsoft.com/ws/2008/06/identity/claims">
          <saml:AttributeValue>2026-12-24T13:29:55.000Z</saml:AttributeValue>
        </saml:Attribute>
        <saml:Attribute AttributeName="groups" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
          <saml:AttributeValue>developers</saml:AttributeValue>
        </saml:Attribute>
      </saml:AttributeStatement>
      <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
          <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
          <ds:Reference URI="#_0ee832583a37fb7ce846ed2a2cee87b1">
            <ds:Transforms>
              <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
              <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
            </ds:Transforms>
            <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            <ds:DigestValue>yEd+kOGL2V62Hc5uMHi57v6mCh6N80RWozxRtE9lGgs=</ds:DigestValue>
          </ds:Reference>
        </ds:SignedInfo>
        <ds:SignatureValue>MnlT3RjDD9YIp3rKfqsJRw5u…</ds:SignatureValue>
        <ds:KeyInfo>
          <ds:X509Data>
            <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
            <!-- and the rest of its chain -->
          </ds:X509Data>
        </ds:KeyInfo>
      </ds:Signature>
    </saml:Assertion>
  </t:RequestedSecurityToken>
  <t:TokenType>urn:oasis:names:tc:SAML:1.0:assertion</t:TokenType>
  <t:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</t:RequestType>
  <t:KeyType>http://schemas.xmlsoap.org/ws/2005/05/identity/NoProofKey</t:KeyType>
</t:RequestSecurityTokenResponse>
```

<!-- algorithms -->

**The same document in three algorithms:**

| | `SignatureMethod` | Signature | Whole document |
|---|---|---|---|
| Classical | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | 256 bytes | 10,950 characters |
| Hybrid | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384` | 3,411 bytes | 13,131 characters |
| Post-quantum | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | 3,309 bytes | 12,883 characters |

*Hybrid, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384"/>
    <ds:Reference URI="#_3f3a82003313972e5a7fe69c63c00fb4">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>
      <ds:DigestValue>CouuPSkXQdIgq9DbXYHFJmIIszJGSflUPPWufWsPLaWhDzzBZYF92Djs0B2/KLftN0JZX+lEswQPoc/+DYsi0A==</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>46QKJIs2SeLTVyoN95zUH0Yy…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIK1jCCCl2gAwIBAgIQLfUH…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

*Post-quantum, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/>
    <ds:Reference URI="#_7d03d564721583a325978d5b0e428662">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
      <ds:DigestValue>F9ABk/Lh8xXCgMkLobq6PkM3zDdYKOztWfTiL6eMby0ASeXJCQpiPQECoFYdrhe5</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>vGEyvp4F9lf1YfhZceLAjpVg…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIKkzCCChqgAwIBAgIQRhFo…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

<!-- /algorithms -->

### WS-Trust RSTR carrying a SAML 2.0 assertion

A WS-Trust 1.3 `Issue` over SOAP 1.2 with a `UsernameToken`. With no
`TokenType`, the token is a signed SAML 2.0 assertion from the SAML 2.0
identity provider's builder, issued under the realm's OAuth 2.0 issuer — the
`iss` a WS-Trust JWT carries too (#523):

```xml
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
    xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512"
    xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy"
    xmlns:wsa="http://www.w3.org/2005/08/addressing">
  <s:Header><wsse:Security><wsse:UsernameToken>
    <wsse:Username>alice</wsse:Username><wsse:Password>x</wsse:Password>
  </wsse:UsernameToken></wsse:Security></s:Header>
  <s:Body><wst:RequestSecurityToken>
    <wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>
    <wsp:AppliesTo><wsa:EndpointReference>
      <wsa:Address>https://rp.example.org/</wsa:Address>
    </wsa:EndpointReference></wsp:AppliesTo>
  </wst:RequestSecurityToken></s:Body>
</s:Envelope>
```

*POSTed to `/sts`, answered:*

```xml
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
  <soap:Header>
    <wsa:Action xmlns:wsa="http://www.w3.org/2005/08/addressing">http://docs.oasis-open.org/ws-sx/ws-trust/200512/RSTRC/IssueFinal</wsa:Action>
  </soap:Header>
  <soap:Body>
    <wst:RequestSecurityTokenResponseCollection xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <wst:RequestSecurityTokenResponse>
        <wst:TokenType>http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0</wst:TokenType>
        <wst:RequestedSecurityToken>
          <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_4533228389d4df9692e9986d58727df1" Version="2.0" IssueInstant="2026-12-24T13:29:56.106Z">
            <saml:Issuer>https://127.0.0.1:38081</saml:Issuer>
            <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
                <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
                <ds:Reference URI="#_4533228389d4df9692e9986d58727df1">
                  <ds:Transforms>
                    <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                    <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                  </ds:Transforms>
                  <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                  <ds:DigestValue>f66vYVmDSoRRDpuwoy8zpvYe/lt5hi4fCj5wp9ZrxNk=</ds:DigestValue>
                </ds:Reference>
              </ds:SignedInfo>
              <ds:SignatureValue>komPS33BlhClWTgbNv7E0Cyn…</ds:SignatureValue>
              <ds:KeyInfo>
                <ds:X509Data>
                  <ds:X509Certificate>MIID3TCCA2OgAwIBAgIQP2+3…</ds:X509Certificate>
                  <!-- and the rest of its chain -->
                </ds:X509Data>
              </ds:KeyInfo>
            </ds:Signature>
            <saml:Subject>
              <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameID>
              <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>
            </saml:Subject>
            <saml:Conditions NotBefore="2026-12-24T13:29:56.106Z" NotOnOrAfter="2026-12-24T14:29:56.106Z">
              <saml:AudienceRestriction>
                <saml:Audience>https://rp.example.org/</saml:Audience>
              </saml:AudienceRestriction>
            </saml:Conditions>
            <saml:AuthnStatement AuthnInstant="2026-12-24T13:29:56.106Z" SessionIndex="_4533228389d4df9692e9986d58727df1">
              <saml:AuthnContext>
                <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
              </saml:AuthnContext>
            </saml:AuthnStatement>
            <saml:AttributeStatement>
              <saml:Attribute Name="name">
                <saml:AttributeValue>alice</saml:AttributeValue>
              </saml:Attribute>
              <saml:Attribute Name="issuedBy">
                <saml:AttributeValue>https://127.0.0.1:38081</saml:AttributeValue>
              </saml:Attribute>
              <saml:Attribute Name="groups">
                <saml:AttributeValue>developers</saml:AttributeValue>
              </saml:Attribute>
            </saml:AttributeStatement>
          </saml:Assertion>
        </wst:RequestedSecurityToken>
        <wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" xmlns:wsa="http://www.w3.org/2005/08/addressing">
          <wsa:EndpointReference>
            <wsa:Address>https://rp.example.org/</wsa:Address>
          </wsa:EndpointReference>
        </wsp:AppliesTo>
        <wst:Lifetime xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
          <wsu:Created>2026-12-24T13:29:56.120Z</wsu:Created>
          <wsu:Expires>2026-12-24T14:29:56.120Z</wsu:Expires>
        </wst:Lifetime>
        <wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer</wst:KeyType>
        <wst:RequestedAttachedReference>
          <wsse:SecurityTokenReference xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
            <wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLID">_4533228389d4df9692e9986d58727df1</wsse:KeyIdentifier>
          </wsse:SecurityTokenReference>
        </wst:RequestedAttachedReference>
      </wst:RequestSecurityTokenResponse>
    </wst:RequestSecurityTokenResponseCollection>
  </soap:Body>
</soap:Envelope>
```

<!-- algorithms -->

**The same document in three algorithms:**

| | `SignatureMethod` | Signature | Whole document |
|---|---|---|---|
| Classical | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | 256 bytes | 9,865 characters |
| Hybrid | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384` | 3,411 bytes | 12,046 characters |
| Post-quantum | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | 3,309 bytes | 11,798 characters |

*Hybrid, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384"/>
    <ds:Reference URI="#_54c1cc1704a6930994193c1dd1f2b411">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>
      <ds:DigestValue>ePTSEvieXxNGRXk0Z31qKj62+nm/S13lkXYTSw+pEvPaAvbJ15grZJgUUb0NOD+XOYG6+BEChlstAH3Kbbb56w==</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>fgR3uXKsu3ADlbUOMuzeNqN0…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIK1jCCCl2gAwIBAgIQLfUH…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

*Post-quantum, the first signature:*

```xml
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"/>
    <ds:Reference URI="#_886fdec99af4a284736f8da85392b6ae">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/>
      <ds:DigestValue>LcYX0sZOPfvJFNTTZUjTjUfLR9lTlsvGa3WTrwvK8v0ELZuQk01u50pGyBD+gZzI</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>izSnKIs0m8YKUI1Mg4QY9wOg…</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>MIIKkzCCChqgAwIBAgIQRhFo…</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

<!-- /algorithms -->

### WS-Trust RSTR carrying a JWT

*Earlier capture (see the note at the top).*

The same request with
`<wst:TokenType>urn:ietf:params:oauth:token-type:jwt</wst:TokenType>`. The
JWT is decoded under [Other JWTs](#ws-trust-jwt).

```xml
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
  <soap:Header>
    <wsa:Action xmlns:wsa="http://www.w3.org/2005/08/addressing">http://docs.oasis-open.org/ws-sx/ws-trust/200512/RSTRC/IssueFinal</wsa:Action>
  </soap:Header>
  <soap:Body>
    <wst:RequestSecurityTokenResponseCollection xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <wst:RequestSecurityTokenResponse>
        <wst:TokenType>urn:ietf:params:oauth:token-type:jwt</wst:TokenType>
        <wst:RequestedSecurityToken>
          <wsse:BinarySecurityToken xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" ValueType="urn:ietf:params:oauth:token-type:jwt">eyJhbGciOiJSUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN0cy01ZThjYzBjOGNiNDQiLCJ4NXUiOiJodHRwczovLzEyNy4wLjAuMTozODA4MS9wa2kvY2hhaW4vZGVmYXVsdC85YmIyOWFjZTRjYWQ5ZWNjYTA2OWZmM2VhYTM2OWQzYTNiMmYwMjAwODIyYmEzMmM4ZmJkNDRlNzM0ZjdlOTFiLnBlbSJ9.eyJncm91cHMiOlsiZGV2ZWxvcGVycyJdLCJpc3MiOiJodHRwczovLzEyNy4wLjAuMTozODA4MSIsInN1YiI6InVybjp1dWlkOjAxNmRjOGYxLTFiYzQtNTVkOS05NjU3LTliMmViYjNjZDRkMiIsIm5hbWUiOiJhbGljZSIsImlhdCI6MTc5MTQ3OTc3NSwiZXhwIjoxNzkxNDgzMzc1LCJqdGkiOiJKSVVWMEpFUWFzbzNYeFdRMWtwb3p2Y0UiLCJhdWQiOiJodHRwczovL3JwLmV4YW1wbGUub3JnLyJ9.BU6suB85mee1RoLVHMpi6iC35SSrK4CfVXgrKNRUk6HxjQr2Cj9JNIQZr7U5EPgptzFO5F1H3J3G0jrBvweCZT2KFwg65naiefsk9NJvzE3aOa0mZaq45q9W0gwQVVe8qjJ0gj4MBvbQrkTLfKDGl5pdLY7IWqNu9AToaj-pJ3oXhcPHX1LmC5Htt2OY0qvTN2QMFT7EixgVzPqbGUq1yXVEK4jg7pUBFxKXU4fjWctpYB_dVRF63D4ybvI5QRWJv5BQo-FTDgKT8dQKTmqibgSp9LXjb3xZ_or7HmdREFtFLtKjz82KeH-o8egBHqo0dXoCeClrcUIJnk0EXQo9rw</wsse:BinarySecurityToken>
        </wst:RequestedSecurityToken>
        <wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" xmlns:wsa="http://www.w3.org/2005/08/addressing">
          <wsa:EndpointReference>
            <wsa:Address>https://rp.example.org/</wsa:Address>
          </wsa:EndpointReference>
        </wsp:AppliesTo>
        <wst:Lifetime xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
          <wsu:Created>2026-10-08T17:16:15.924Z</wsu:Created>
          <wsu:Expires>2026-10-08T18:16:15.924Z</wsu:Expires>
        </wst:Lifetime>
        <wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer</wst:KeyType>
      </wst:RequestSecurityTokenResponse>
    </wst:RequestSecurityTokenResponseCollection>
  </soap:Body>
</soap:Envelope>
```

## Shared Signals: SSF, CAEP and RISC

Every Security Event Token (SET, [RFC 8417](https://www.rfc-editor.org/rfc/rfc8417))
is a JWT with `typ` `secevent+jwt`, signed with the realm key. The samples
below were collected over one poll stream
([RFC 8936](https://www.rfc-editor.org/rfc/rfc8936)). The receiver was a
client, `ssf-rx`, holding a `client_credentials` token with
`ssf.manage` (the write scope, which includes read):

```bash
curl -X POST https://127.0.0.1:38081/ssf/stream -H "Authorization: Bearer $SSF_TOKEN" \
  -H 'content-type: application/json' -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}'
# PATCH /ssf/stream with events_requested = every entry of events_supported, then:
curl -X POST https://127.0.0.1:38081/ssf/poll -H "Authorization: Bearer $SSF_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"stream_id":"ssf-4CjOiyKch_W6IEaK","maxEvents":50,"returnImmediately":true}'
```

`aud` is the receiver's client id, which the transmitter assigns.
The header is the same on every SET:

```json
{
  "alg": "ES384",
  "typ": "secevent+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

Some of the events below were caused by real activity: a sign-in, a single
sign-on, a sign-out, an administrator setting a password, and disabling and
re-enabling an account. The rest were sent by hand with
`POST /admin-api/ssf/transmit`, because this service never emits them itself.
[CAEP events](caep-events.md) says which activity fires which event.

**Every event below was captured in all three algorithms**
(`ssf.signingAlgorithm`). Only the header's `alg` and `kid` and the signature
change, so each event's payload is shown once, and the size of one of them,
`session-established`, stands for the rest:

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 1,344 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,412 bytes | 5,793 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,639 characters |

### SSF

#### Verification

Sent on `POST /ssf/verify` (or the console's *Verify*). It carries `state` when the receiver sent one. Its subject is the stream itself.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "eYUWicLwZ2WbYh1PWVeqGQ",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/ssf/event-type/verification": {
      "state": "docs-1"
    }
  },
  "sub_id": {
    "format": "opaque",
    "id": "ssf-4CjOiyKch_W6IEaK"
  },
  "txn": "jODIXwhZC_k-uBmWa4hYUQ"
}
```

### CAEP

The three session events name a **complex subject**: the person as
`iss_sub` and the session as `opaque`. The session `id` and `ext_id` are
the `sid` of an ID Token from the same session.

#### session-established

Fired by the sign-in at `/authn/login` during an authorization code flow.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "Pjrlg96ZPfcSNta9YUF5cg",
  "iat": 1798118992,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/session-established": {
      "fp_ua": "2kr-HoIXfTqGCUeMTNwIgENyEBhAfEWNrOdwx3Biyms",
      "acr": "1",
      "amr": [
        "pwd"
      ],
      "ext_id": "4WMx0yrXfxYAC89BU-NL-B-ok1AZNKot",
      "event_timestamp": 1798118992,
      "initiating_entity": "user",
      "reason_admin": {
        "en": "A session was created at OAuth 2.0 / OIDC."
      },
      "reason_user": {
        "en": "You signed in."
      }
    }
  },
  "sub_id": {
    "format": "complex",
    "user": {
      "format": "iss_sub",
      "iss": "https://127.0.0.1:38081",
      "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
    },
    "session": {
      "format": "opaque",
      "id": "4WMx0yrXfxYAC89BU-NL-B-ok1AZNKot"
    }
  },
  "txn": "jXpyO4EA2CvBWS2YfTJNrA",
  "toe": 1798118992
}
```

#### session-presented

Fired when an existing session answered a request without a new sign-in. This one is a second application on the same session.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "ToUAPoKluYCtIDSgMe1_oA",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/session-presented": {
      "fp_ua": "2kr-HoIXfTqGCUeMTNwIgENyEBhAfEWNrOdwx3Biyms",
      "ext_id": "2LuqvLTHShSYHPAarkyBc9cg9pILHs7q",
      "event_timestamp": 1798118991,
      "initiating_entity": "user",
      "reason_admin": {
        "en": "An existing session was presented at OAuth 2.0 / OIDC and honoured without a new authentication."
      },
      "reason_user": {
        "en": "You are still signed in."
      }
    }
  },
  "sub_id": {
    "format": "complex",
    "user": {
      "format": "iss_sub",
      "iss": "https://127.0.0.1:38081",
      "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
    },
    "session": {
      "format": "opaque",
      "id": "2LuqvLTHShSYHPAarkyBc9cg9pILHs7q"
    }
  },
  "txn": "xlqrmtHEBb4nJE12ji0rkQ",
  "toe": 1798118991
}
```

#### session-revoked

Fired by `POST /logout`.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "FKdlHzxBRaOo2i7HVVUEOQ",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
      "event_timestamp": 1798118991,
      "initiating_entity": "user",
      "reason_admin": {
        "en": "The session was ended by the person's own sign-out at /logout."
      },
      "reason_user": {
        "en": "You have been signed out."
      }
    }
  },
  "sub_id": {
    "format": "complex",
    "user": {
      "format": "iss_sub",
      "iss": "https://127.0.0.1:38081",
      "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
    },
    "session": {
      "format": "opaque",
      "id": "2LuqvLTHShSYHPAarkyBc9cg9pILHs7q"
    }
  },
  "txn": "VnHhEMX3QE8GxUy3p1nlAA",
  "toe": 1798118991
}
```

#### credential-change

Fired by `POST /admin-api/users/set-password`.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "ExNFzbd9vHx0LT_EY5RKoQ",
  "iat": 1798118992,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/credential-change": {
      "credential_type": "password",
      "change_type": "update",
      "event_timestamp": 1798118992,
      "initiating_entity": "admin",
      "reason_admin": {
        "en": "An administrator set the password of alice."
      },
      "reason_user": {
        "en": "Your password was changed by an administrator."
      }
    }
  },
  "sub_id": {
    "format": "complex",
    "user": {
      "format": "iss_sub",
      "iss": "https://127.0.0.1:38081",
      "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
    }
  },
  "txn": "Bw28_ZCULbdjsB1aGY-fjw",
  "toe": 1798118992
}
```

#### assurance-level-change

Sent by hand here. The service sends it itself when a re-authentication on a held session moves its `acr`.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "oS9hPFAyoTlYre6lBYqj4A",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change": {
      "namespace": "NIST-AAL",
      "current_level": "nist-aal2",
      "previous_level": "nist-aal1",
      "change_direction": "increase"
    }
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "3xtCmwZH9GN9yNbAxNgbug"
}
```

#### token-claims-change

Sent by hand here. The service sends it itself only when a GNAP grant is modified.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "XPhS4-9P3fxa5M0mEOLG3A",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/token-claims-change": {
      "claims": {
        "role": "auditor"
      }
    }
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "5xEiN4keGLEBK2C1YtCbFw"
}
```

#### device-compliance-change

Sent by hand here.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "9LvsiYysU2eVYPvt-AWYTQ",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change": {
      "previous_status": "compliant",
      "current_status": "not-compliant"
    }
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "liGy-t3obMO6CWAHFTLFvw"
}
```

#### risk-level-change

By hand only.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "I_VQkCz6YpVBoOzp7kZKGw",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/risk-level-change": {
      "principal": "USER",
      "risk_reason": "PASSWORD_FOUND_IN_DATA_BREACH",
      "current_level": "HIGH",
      "previous_level": "LOW"
    }
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "myVMtEZUVDYos_dzhaKtbA"
}
```

### RISC

#### account-disabled

Fired by `POST /admin-api/users/disable`. `reason` is RISC's own vocabulary (`hijacking` or `bulk-account`), not the reason the administrator typed.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "qszqjsGBdPVojdl2CoY2Xw",
  "iat": 1798118992,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled": {}
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "gowvYKbTbcZSqKdWztZYKw"
}
```

#### account-enabled

Fired by `POST /admin-api/users/enable`.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "b6B-lPYRVdGOSyM_TD1xuA",
  "iat": 1798118992,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/account-enabled": {}
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "pNVrooxz3Bv6uQvhzR07Ag"
}
```

#### credential-compromise

Sent by hand.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "glkvJKxxHiXMnFupqqcL3A",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/credential-compromise": {
      "credential_type": "password",
      "reason_admin": {
        "en": "Found in a public breach corpus"
      }
    }
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "mL1OCdjam6HymcTn134Txg"
}
```

#### account-credential-change-required

Sent by hand.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "rWuUCDf0QP7r7mMpKIDI3w",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required": {}
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "4OPIYlEWlXjZhYcyJNQpcA"
}
```

#### identifier-changed

Sent by hand.

```json
{
  "iss": "https://127.0.0.1:38081",
  "jti": "iq6r6pTMjEoxxTPyezfSRw",
  "iat": 1798118991,
  "aud": "ssf-rx",
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/identifier-changed": {
      "new-value": "alice.new@example.com"
    }
  },
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://127.0.0.1:38081",
    "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2"
  },
  "txn": "x9QMsythftZUmix-p_E2rw"
}
```

The stream also offers the rest of RISC: `account-purged`,
`identifier-recycled`, `opt-in`, the three `opt-out-*` events,
`recovery-activated`, `recovery-information-changed` and `sessions-revoked`.
It offers `urn:iya:sts:secevent:event-type:signing-key-rotated`, this
service's own event, too. `GET /admin/risc` and `GET /admin-api/risc` list
what each carries.

## Verifiable credentials and status lists

Issued at `POST /oid4vci/credential` ([OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html))
with an access token and a holder key proof (`openid4vci-proof+jwt`, ES256,
the holder's public key in the header):

```bash
curl -X POST https://127.0.0.1:38081/oid4vci/nonce            # c_nonce for the proof
curl -X POST https://127.0.0.1:38081/oid4vci/credential \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'content-type: application/json' \
  -d '{"credential_configuration_id":"IdentityCredential","proofs":{"jwt":["<proof JWT>"]}}'
```

The claim values (Alice Anderson of Westerveld) are invented in development
mode.

**These carry their certificate chain in `x5c`**, where the JWTs above name
it with `x5u`. A wallet may have to check a credential with no network, and
the HAIP 1.0 profile requires `x5c`. The setting is `oid4vci.credentialCertificateHeader`. A credential
is signed with a key of its own, not the realm's OAuth key. The chain holds
certificates signed by the authorities, so it adds to the size whatever the
credential's own algorithm is.

### SD-JWT VC (`dc+sd-jwt`)

The issuer-signed JWT, then one `~`-separated **disclosure** per selectively
disclosable claim, then a trailing `~`. Each disclosure is
`[salt, name, value]`, and its SHA-256 is one of the `_sd` digests. There is
one more digest than disclosures because a decoy is added. `cnf.jwk` is the
holder's key, which a presentation must prove.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6ImRjK3NkLWp3dCIsImtpZCI6InN0cy12…V9jb2RlIjoiTkxEIn1d~
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "dc+sd-jwt",
  "kid": "sts-vc-es384-b90c1fae",
  "x5c": [
    "MIIEWDCCA92gAwIBAgIQNN3YEo/hBUT3RhODgRuV…",
    "MIIDajCCAvCgAwIBAgIQYi8KgWO8gzaEBoTBody1…",
    "MIIDQTCCAsegAwIBAgIQZA4QD9RTYYakY9uB0Rqf…"
  ]
}
```

*Payload:*

```json
{
  "iss": "https://127.0.0.1:38081",
  "iat": 1798117200,
  "nbf": 1798117200,
  "exp": 1800712800,
  "vct": "urn:iya:sts:sd-jwt-vc:identity",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "cnf": {
    "jwk": {
      "kty": "EC",
      "x": "inT88l2Nv5mWrvzkW-kgWlskWlkKIXZslWTWsRefiAo",
      "y": "xiVQ9QF7VmIIu9nROFUBUbWua5tzUyfgZun9Aq-v9ks",
      "crv": "P-256"
    }
  },
  "_sd_alg": "sha-256",
  "_sd": [
    "2xJ9zbj2i0B48gBSZ81bXwI2Rf5LJJT22AHsMe_lO-8",
    "8earYsrsqpfQ9NVjGVZJQZ-KtdR8D0cmXGUtgDx1eWk",
    "LB-rFq0JvEsVVbdnw7ykm16KglU_KeGJmCFWgW6zfFY",
    "V2-C6Rs1MSZfngDQUaJAyblIHZKAsWJqnprI263pn8A",
    "XGdvx0McudxRGveOd8KiS5yruQNAoMR61iElvwTdY8M",
    "itNcwaitlqLXc4pKf_Wshvy9gSQzJpNlA5PBYg6zWQo",
    "nhjVvM2MX39zOoq1Z1hie9LiNikZBy18cInE1xbg5VQ"
  ],
  "status": {
    "status_list": {
      "idx": 63764,
      "uri": "https://127.0.0.1:38081/oid4vci/status-lists/1"
    }
  }
}
```

*Disclosures, decoded:*

```json
["1FX6t9EtDisWLZG2Zgx66g","given_name","Alice"]
["_VxS3d51_dhESfcst6Rt1w","family_name","Anderson"]
["k0Nxc5ppgLsALKMowG-1Sw","email","alice@example.com"]
["99VM2oRswvUMTRowmJvjrg","birthdate","1967-11-16"]
["1ZHKwWaWYbsEyW4FlKfTFw","nationalities",["NLD"]]
["b4Q3PSWYvipSlDte9I3-Fw","address",{"street_address":"891 Mock Lane","locality":"Westerveld","region":"Utrecht","postal_code":"4395 LG","country":"NL","country_code":"NLD"}]
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 6,865 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,413 bytes | 14,797 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 14,463 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJkYytzZC1qd3QiLCJ4NWMiOlsiTUlJTC9qQ0NDNFdnQXdJQkFn…V9jb2RlIjoiTkxEIn1d~
```

*Header:*

```json
{
  "typ": "dc+sd-jwt",
  "x5c": [
    "MIIL/jCCC4WgAwIBAgIQHkQfad9wjiJyVsEWba7v…",
    "MIIDajCCAvCgAwIBAgIQI1lqGn0W3m/vs+rkgQXg…",
    "MIIDQTCCAsegAwIBAgIQORYaU6wfvQ7KE8ia+haP…"
  ],
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-vc-ml-dsa-65-es384-e7dd1186"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJkYytzZC1qd3QiLCJ4NWMiOlsiTUlJTG1UQ0NDeCtnQXdJQkFn…V9jb2RlIjoiTkxEIn1d~
```

*Header:*

```json
{
  "typ": "dc+sd-jwt",
  "x5c": [
    "MIILmTCCCx+gAwIBAgIQLeifDtSlRowwhhOmKrFU…",
    "MIIDazCCAvCgAwIBAgIQbzDTSHCVyBYhI8pcQnyh…",
    "MIIDQTCCAsegAwIBAgIQL+SqyuWDTIbd5ZkT47tD…"
  ],
  "alg": "ML-DSA-65",
  "kid": "sts-vc-ml-dsa-65-5200b304"
}
```

<!-- /algorithms -->

### W3C VC as a JWT (`jwt_vc_json`)

The VC Data Model 1.1 credential inside a `vc` claim. `credentialStatus`
points at the two Bitstring Status Lists, and `status` at the Token Status
List.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6InN0cy12Yy1lczM4…eMy8E3V8UgNC2sm7mYSS
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "JWT",
  "kid": "sts-vc-es384-b90c1fae",
  "x5c": [
    "MIIEWDCCA92gAwIBAgIQNN3YEo/hBUT3RhODgRuV…",
    "MIIDajCCAvCgAwIBAgIQYi8KgWO8gzaEBoTBody1…",
    "MIIDQTCCAsegAwIBAgIQZA4QD9RTYYakY9uB0Rqf…"
  ]
}
```

*Payload:*

```json
{
  "iss": "https://127.0.0.1:38081",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "iat": 1798117200,
  "nbf": 1798117200,
  "exp": 1800712800,
  "jti": "urn:uuid:46f6e788-281b-41ba-af0c-5fa46cd3c3a8",
  "cnf": {
    "jwk": {
      "kty": "EC",
      "x": "inT88l2Nv5mWrvzkW-kgWlskWlkKIXZslWTWsRefiAo",
      "y": "xiVQ9QF7VmIIu9nROFUBUbWua5tzUyfgZun9Aq-v9ks",
      "crv": "P-256"
    }
  },
  "vc": {
    "@context": [
      "https://www.w3.org/2018/credentials/v1"
    ],
    "type": [
      "VerifiableCredential",
      "IdentityCredential"
    ],
    "issuer": "https://127.0.0.1:38081",
    "issuanceDate": "2026-12-24T13:00:00.000Z",
    "expirationDate": "2027-01-23T14:00:00.000Z",
    "credentialSubject": {
      "id": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
      "given_name": "Alice",
      "family_name": "Anderson",
      "email": "alice@example.com",
      "birthdate": "1967-11-16",
      "nationalities": [
        "NLD"
      ],
      "address": {
        "street_address": "891 Mock Lane",
        "locality": "Westerveld",
        "region": "Utrecht",
        "postal_code": "4395 LG",
        "country": "NL",
        "country_code": "NLD"
      }
    },
    "credentialStatus": [
      {
        "id": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/revocation#103073",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "103073",
        "statusListCredential": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/revocation"
      },
      {
        "id": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/suspension#103073",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "suspension",
        "statusListIndex": "103073",
        "statusListCredential": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/suspension"
      }
    ]
  },
  "status": {
    "status_list": {
      "idx": 103073,
      "uri": "https://127.0.0.1:38081/oid4vci/status-lists/1"
    }
  }
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 7,339 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,411 bytes | 15,261 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 14,928 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJKV1QiLCJ4NWMiOlsiTUlJTC9qQ0NDNFdnQXdJQkFnSVFIa1Fm…NV4kZARnHbhV6eYnY1gY
```

*Header:*

```json
{
  "typ": "JWT",
  "x5c": [
    "MIIL/jCCC4WgAwIBAgIQHkQfad9wjiJyVsEWba7v…",
    "MIIDajCCAvCgAwIBAgIQI1lqGn0W3m/vs+rkgQXg…",
    "MIIDQTCCAsegAwIBAgIQORYaU6wfvQ7KE8ia+haP…"
  ],
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-vc-ml-dsa-65-es384-e7dd1186"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJKV1QiLCJ4NWMiOlsiTUlJTG1UQ0NDeCtnQXdJQkFnSVFMZWlm…AAAAAAAAAAAABAkLFhwl
```

*Header:*

```json
{
  "typ": "JWT",
  "x5c": [
    "MIILmTCCCx+gAwIBAgIQLeifDtSlRowwhhOmKrFU…",
    "MIIDazCCAvCgAwIBAgIQbzDTSHCVyBYhI8pcQnyh…",
    "MIIDQTCCAsegAwIBAgIQL+SqyuWDTIbd5ZkT47tD…"
  ],
  "alg": "ML-DSA-65",
  "kid": "sts-vc-ml-dsa-65-5200b304"
}
```

<!-- /algorithms -->

### W3C VC with a Data Integrity proof (`ldp_vc`)

VC Data Model 2.0, JSON-LD, signed with a `bbs-2023` base proof (W3C Data
Integrity BBS Cryptosuites v1.0) so a holder can derive a selective-disclosure
proof from it. The subject `id` is the holder's key as a `did:jwk`. The
`proofValue` is cut after its prefix: a base proof is the header bytes
`0xd9 0x5d 0x02` and the CBOR of the BBS signature, the BBS header, the public
key, the HMAC key and the mandatory pointers.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://iyasec.io/contexts/identity/v1"
  ],
  "type": [
    "VerifiableCredential",
    "IdentityCredential"
  ],
  "issuer": "https://127.0.0.1:38081",
  "validFrom": "2026-12-24T13:29:54.000Z",
  "validUntil": "2027-01-23T13:29:54.000Z",
  "credentialSubject": {
    "id": "did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2…",
    "given_name": "Alice",
    "family_name": "Anderson",
    "email": "alice@example.com",
    "birthDate": "1967-11-16",
    "nationality": "NLD",
    "streetAddress": "891 Mock Lane",
    "locality": "Westerveld",
    "region": "Utrecht",
    "country": "NL"
  },
  "credentialStatus": [
    {
      "id": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/revocation#38797",
      "type": "BitstringStatusListEntry",
      "statusPurpose": "revocation",
      "statusListIndex": "38797",
      "statusListCredential": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/revocation"
    },
    {
      "id": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/suspension#38797",
      "type": "BitstringStatusListEntry",
      "statusPurpose": "suspension",
      "statusListIndex": "38797",
      "statusListCredential": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/suspension"
    }
  ],
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "bbs-2023",
    "verificationMethod": "https://127.0.0.1:38081/bbs/keys/bbs-3VMlpdd-5oB0iZjG-eRb7B",
    "proofPurpose": "assertionMethod",
    "proofValue": "u2V0ChVhQrfpbz-Zlzdr_kx1lu5UpCgaY_IRC2nm…"
  }
}
```
**There is one sample because there is one cryptosuite.** `bbs-2023` rests on
pairing-based curves, no post-quantum or hybrid suite offers the same selective
disclosure, and none is standardized. A holder who needs a post-quantum
signature takes the [SD-JWT VC](#sd-jwt-vc-dcsd-jwt).

### Token Status List (`statuslist+jwt`)

`GET /oid4vci/status-lists/1`. `lst` is the zlib-compressed, base64url list,
`bits` per credential. The credential's `status.status_list.idx` is its
position in the list.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6InN0YXR1c2xpc3Qrand0Iiwia2lkIjoi…-VviMQfOK39Wfv3FCtuJ
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "statuslist+jwt",
  "kid": "sts-vc-es384-b90c1fae",
  "x5c": [
    "MIIEWDCCA92gAwIBAgIQNN3YEo/hBUT3RhODgRuV…",
    "MIIDajCCAvCgAwIBAgIQYi8KgWO8gzaEBoTBody1…",
    "MIIDQTCCAsegAwIBAgIQZA4QD9RTYYakY9uB0Rqf…"
  ]
}
```

*Payload:*

```json
{
  "sub": "https://127.0.0.1:38081/oid4vci/status-lists/1",
  "iat": 1798118994,
  "exp": 1798205394,
  "ttl": 300,
  "status_list": {
    "bits": 2,
    "lst": "eNrtwQEBAAAAgJD-r-4ICgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYgAAAAQ",
    "aggregation_uri": "https://127.0.0.1:38081/oid4vci/status-lists"
  }
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 5,637 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,411 bytes | 13,567 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 13,233 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCIsIng1YyI6WyJNSUlML2pDQ0M0V2dB…MgZvvwHiUzIfc246cQAs
```

*Header:*

```json
{
  "typ": "statuslist+jwt",
  "x5c": [
    "MIIL/jCCC4WgAwIBAgIQHkQfad9wjiJyVsEWba7v…",
    "MIIDajCCAvCgAwIBAgIQI1lqGn0W3m/vs+rkgQXg…",
    "MIIDQTCCAsegAwIBAgIQORYaU6wfvQ7KE8ia+haP…"
  ],
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-vc-ml-dsa-65-es384-e7dd1186"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCIsIng1YyI6WyJNSUlMbVRDQ0N4K2dB…AAAAAAAAAAAACBETFxoh
```

*Header:*

```json
{
  "typ": "statuslist+jwt",
  "x5c": [
    "MIILmTCCCx+gAwIBAgIQLeifDtSlRowwhhOmKrFU…",
    "MIIDazCCAvCgAwIBAgIQbzDTSHCVyBYhI8pcQnyh…",
    "MIIDQTCCAsegAwIBAgIQL+SqyuWDTIbd5ZkT47tD…"
  ],
  "alg": "ML-DSA-65",
  "kid": "sts-vc-ml-dsa-65-5200b304"
}
```

<!-- /algorithms -->

### Bitstring Status List credential (`vc+jwt`)

`GET /oid4vci/status-lists/bitstring/revocation` (and `…/suspension`).
`encodedList` is the multibase, GZIP-compressed bitstring.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6InZjK2p3dCIsImtpZCI6InN0cy12Yy1l…i_3nUx_6AV9lUespTmxF
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "vc+jwt",
  "kid": "sts-vc-es384-b90c1fae",
  "x5c": [
    "MIIEWDCCA92gAwIBAgIQNN3YEo/hBUT3RhODgRuV…",
    "MIIDajCCAvCgAwIBAgIQYi8KgWO8gzaEBoTBody1…",
    "MIIDQTCCAsegAwIBAgIQZA4QD9RTYYakY9uB0Rqf…"
  ],
  "cty": "vc"
}
```

*Payload:*

```json
{
  "iat": 1798118994,
  "@context": [
    "https://www.w3.org/ns/credentials/v2"
  ],
  "id": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/revocation",
  "type": [
    "VerifiableCredential",
    "BitstringStatusListCredential"
  ],
  "issuer": "https://127.0.0.1:38081",
  "validFrom": "2026-12-24T13:29:54.653Z",
  "validUntil": "2026-12-25T13:29:54.653Z",
  "credentialSubject": {
    "id": "https://127.0.0.1:38081/oid4vci/status-lists/bitstring/revocation#list",
    "type": "BitstringStatusList",
    "statusPurpose": "revocation",
    "encodedList": "uH4sIAAAAAAACA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA",
    "ttl": 300000
  }
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 6,053 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,411 bytes | 13,983 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 13,649 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJ2Yytqd3QiLCJ4NWMiOlsiTUlJTC9qQ0NDNFdnQXdJQkFnSVFI…qMUxRvTglnDVzsZs4Nx6
```

*Header:*

```json
{
  "typ": "vc+jwt",
  "x5c": [
    "MIIL/jCCC4WgAwIBAgIQHkQfad9wjiJyVsEWba7v…",
    "MIIDajCCAvCgAwIBAgIQI1lqGn0W3m/vs+rkgQXg…",
    "MIIDQTCCAsegAwIBAgIQORYaU6wfvQ7KE8ia+haP…"
  ],
  "alg": "ML-DSA-65-ES384",
  "cty": "vc",
  "kid": "sts-vc-ml-dsa-65-es384-e7dd1186"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJ2Yytqd3QiLCJ4NWMiOlsiTUlJTG1UQ0NDeCtnQXdJQkFnSVFM…AAAAAAAAAAAABAYMFB4l
```

*Header:*

```json
{
  "typ": "vc+jwt",
  "x5c": [
    "MIILmTCCCx+gAwIBAgIQLeifDtSlRowwhhOmKrFU…",
    "MIIDazCCAvCgAwIBAgIQbzDTSHCVyBYhI8pcQnyh…",
    "MIIDQTCCAsegAwIBAgIQL+SqyuWDTIbd5ZkT47tD…"
  ],
  "alg": "ML-DSA-65",
  "cty": "vc",
  "kid": "sts-vc-ml-dsa-65-5200b304"
}
```

<!-- /algorithms -->

### OpenID4VP request object (`oauth-authz-req+jwt`)

This service's verifier asks a wallet for a presentation with a signed
request object, passed by reference
([OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html),
RFC 9101). A verification started with `POST /admin-api/verifications/start`
and `"by": "reference"` hands the wallet a `request_uri`, and the wallet fetches the object from
`/oid4vp/request/{id}`. The query is DCQL. The long algorithm lists in
`client_metadata` are shortened here.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6Im9hdXRoLWF1dGh6LXJlcStqd3QiLCJr…rbyxHE0GRSNaoaVdw0Ig
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "oauth-authz-req+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "iss": "sts-verifier",
  "aud": "https://self-issued.me/v2",
  "iat": 1798118994,
  "exp": 1798119594,
  "client_id": "sts-verifier",
  "response_type": "vp_token",
  "response_mode": "direct_post",
  "nonce": "d3mAIFaK9nP90HLxtwOvSFSWiQxEkf2svd9heO_uyxk",
  "state": "-flz0SIH6fBy68rJ3Z5nXBqy",
  "client_metadata": {
    "vp_formats_supported": {
      "dc+sd-jwt": {
        "sd-jwt_alg_values": [
          "RS256",
          "RS384",
          "RS512",
          "PS256",
          "…"
        ],
        "kb-jwt_alg_values": [
          "RS256",
          "RS384",
          "RS512",
          "PS256",
          "…"
        ]
      },
      "jwt_vc_json": {
        "alg_values": [
          "RS256",
          "RS384",
          "RS512",
          "PS256",
          "…"
        ]
      },
      "ldp_vc": {
        "proof_type_values": [
          "DataIntegrityProof"
        ],
        "cryptosuite_values": [
          "bbs-2023",
          "ecdsa-jcs-2019",
          "eddsa-jcs-2022",
          "mldsa44-jcs-2024",
          "slhdsa128-jcs-2024"
        ]
      },
      "mso_mdoc": {
        "issuerauth_alg_values": [
          -7,
          -9,
          -35,
          -51,
          -36,
          -52,
          -8,
          -19,
          -53,
          -48,
          -49,
          -50,
          -57,
          -56,
          -55,
          -54,
          -58
        ],
        "deviceauth_alg_values": [
          -7,
          -9,
          -35,
          -51,
          -36,
          -52,
          -8,
          -19,
          -53,
          -48,
          -49,
          -50,
          -57,
          -56,
          -55,
          -54,
          -58
        ]
      }
    }
  },
  "response_uri": "https://127.0.0.1:38081/oid4vp/response",
  "dcql_query": {
    "credentials": [
      {
        "id": "identity_credential",
        "format": "dc+sd-jwt",
        "meta": {
          "vct_values": [
            "urn:iya:sts:sd-jwt-vc:identity"
          ]
        },
        "claims": [
          {
            "path": [
              "given_name"
            ]
          },
          {
            "path": [
              "family_name"
            ]
          }
        ]
      }
    ]
  }
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 2,912 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,411 bytes | 7,359 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 7,207 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJvYXV0aC1hdXRoei1yZXErand0IiwieDV1IjoiaHR0cHM6Ly8x…undzE1AgFKPvIFww3c_H
```

*Header:*

```json
{
  "typ": "oauth-authz-req+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJvYXV0aC1hdXRoei1yZXErand0IiwieDV1IjoiaHR0cHM6Ly8x…AAAAAAAAAAAABAsOEBgf
```

*Header:*

```json
{
  "typ": "oauth-authz-req+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### Domain Linkage Credential

[DIF Well Known DID Configuration](https://identity.foundation/.well-known/resources/did-configuration/).
`GET /.well-known/did-configuration.json` returns `linked_dids`, a list of JWT
credentials. Each one binds the realm's `did:web` to its origin, signed by
the key the DID document names in `kid`. The header has no `typ`, as the
specification's examples show.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsImtpZCI6ImRpZDp3ZWI6MTI3LjAuMC4xJTNBMzgw…0ZO1I3L-yz5cfYpbVhIO
```

*Header:*

```json
{
  "alg": "ES384",
  "kid": "did:web:127.0.0.1%3A38081#sts-es384-fe73fc1a"
}
```

*Payload:*

```json
{
  "iss": "did:web:127.0.0.1%3A38081",
  "sub": "did:web:127.0.0.1%3A38081",
  "nbf": 1798118994,
  "exp": 1829654994,
  "vc": {
    "@context": [
      "https://www.w3.org/2018/credentials/v1",
      "https://identity.foundation/.well-known/did-configuration/v1"
    ],
    "issuer": "did:web:127.0.0.1%3A38081",
    "issuanceDate": "2026-12-24T13:29:54.000Z",
    "expirationDate": "2027-12-24T13:29:54.000Z",
    "type": [
      "VerifiableCredential",
      "DomainLinkageCredential"
    ],
    "credentialSubject": {
      "id": "did:web:127.0.0.1%3A38081",
      "origin": "https://127.0.0.1:38081"
    }
  }
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 885 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,413 bytes | 5,335 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,180 characters |

*Hybrid, encoded (shortened):*

```text
eyJhbGciOiJNTC1EU0EtNjUtRVMzODQiLCJraWQiOiJkaWQ6d2ViOjEyNy4w…_ttC-xk96QYirmjEgYx0
```

*Header:*

```json
{
  "alg": "ML-DSA-65-ES384",
  "kid": "did:web:127.0.0.1%3A38081#sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOiJkaWQ6d2ViOjEyNy4wLjAuMSUz…AAAAAAAAAAAABAgPFxwf
```

*Header:*

```json
{
  "alg": "ML-DSA-65",
  "kid": "did:web:127.0.0.1%3A38081#sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### Credential Offer and the pre-authorized code grant

A cross-device offer, made by a signed-in person on `/portal/wallet`
(`POST /account-api/credentials/offers`), draws a QR code for a Credential Offer that
carries a **pre-authorized code**, plus a Transaction Code (`tx_code`) shown on
the page to type into the wallet. The QR code holds:

```text
openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22https%3A%2F%2F…suer.%22%7D%7D%7D%7D
```

*`credential_offer`, decoded:*

```json
{
  "credential_issuer": "https://127.0.0.1:38081",
  "credential_configuration_ids": [
    "IdentityCredential"
  ],
  "grants": {
    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
      "pre-authorized_code": "cmFDJOyaq6yDbmsYzuqxt55-a63_ZMQx",
      "tx_code": {
        "input_mode": "numeric",
        "length": 5,
        "description": "Type the 5-digit code shown by the issuer."
      }
    }
  }
}
```

The wallet redeems it at the token endpoint, and needs no client
authentication and no browser:

```bash
curl -X POST https://127.0.0.1:38081/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code \
  -d pre-authorized_code=cmFDJOyaq6yDbmsYzuqxt55-a63_ZMQx \
  -d tx_code=28479
```

*Issued access token payload:*

```json
{
  "groups": [
    "developers"
  ],
  "iss": "https://127.0.0.1:38081",
  "sub": "urn:uuid:016dc8f1-1bc4-55d9-9657-9b2ebb3cd4d2",
  "aud": "https://127.0.0.1:38081/resource",
  "client_id": "urn:sts:oid4vci:anonymous-wallet",
  "typ": "Bearer",
  "jti": "wLgvClHwKnlopRjgLYLxrw",
  "iat": 1798119172,
  "nbf": 1798119172,
  "exp": 1798122772,
  "status": {
    "status_list": {
      "idx": 16248127,
      "uri": "https://127.0.0.1:38081/status-lists/access-tokens"
    }
  },
  "username": "alice",
  "scope": "identity_credential"
}
```

`sub` is the offered person's subject, the same `urn:uuid:` value their ID
Token carries. It is resolved when the code is redeemed, so it is set even when
the offer was made before the person had a directory entry. The
wallet named no client, which OpenID4VCI section 6.1 allows. RFC 9068 section
2.2 still requires `client_id`, so the token carries
`urn:sts:oid4vci:anonymous-wallet`. A wallet that sends a `client_id` gets
that value instead.

### Token Status List as a CWT (`statuslist+cwt`)

The same list as the `statuslist+jwt` above, asked for with
`Accept: application/statuslist+cwt`. It is a COSE_Sign1 (CBOR tag 18) and
359 bytes on the wire. In CBOR diagnostic notation, with the byte strings
shortened:

```text
== COSE_Sign1:
18([
  h'a201382210781a6170706c69636174696f6e2f7374617475…',
  {
    4: h'7374732d76632d65733338342d3236353166313831'
  },
  h'a502782e68747470733a2f2f3132372e302e302e313a3338…',
  h'48b3a3b03d001d01ffcce6153510892a62c62a9b118d2499…'
])
== protected header:
{
  1: -35,
  16: "application/statuslist+cwt"
}
== payload (CWT claims):
{
  2: "https://127.0.0.1:38081/oid4vci/status-lists/1",
  6: 1798119169,
  4: 1798205569,
  65534: 300,
  65533: {
    "bits": 2,
    "lst": h'78daedc101010000008090feafee080a0000000000000000…',
    "aggregation_uri": "https://127.0.0.1:38081/oid4vci/status-lists"
  }
}
```

The protected header's `1` is the algorithm, and `16` is the COSE `typ`. The
unprotected `4` is the `kid` (`sts-vc-es384-2651f181` as bytes). In the payload,
`2` is `sub`, `6` is `iat`, `4` is `exp`, `65534` is `ttl` and `65533` is
`status_list`, as the Token Status List draft registers them.

| | COSE `alg` | Signature | Whole CWT |
|---|---|---|---|
| Classical | `-35` (ES384) | 96 bytes | 359 bytes |
| Hybrid | `-56` (ML-DSA-65-ES384) | 3,412 bytes | 3,687 bytes |
| Post-quantum | `-49` (ML-DSA-65) | 3,309 bytes | 3,578 bytes |

## GNAP access tokens

GNAP ([RFC 9635](https://www.rfc-editor.org/rfc/rfc9635)) mints all five
token formats that [RFC 9767](https://www.rfc-editor.org/rfc/rfc9767)
registers. Each sample came from a
*trusted* client (`gnapSkipInteraction`) whose application entry sets
`gnapAccessTokenFormat`, with a request signed by the client's ES256 key
(RFC 9421 HTTP message signatures):

```json
POST /gnap
{"client":{"key":{"proof":"httpsig","jwk":{…}}},
 "access_token":{"access":[{"type":"photo-api","actions":["read"],
                            "locations":["https://server.example.net/"]}]}}
```

*The grant response (the same shape for every format; `value` shortened):*

```json
{
  "instance_id": "yWcFlZipTlV-cWQ30Yplab-H",
  "access_token": {
    "value": "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiSldUIiwiY3R5…iWQ4IMQ_PK9Su2mld3cw",
    "access": [
      {
        "type": "photo-api",
        "actions": [
          "read"
        ],
        "locations": [
          "https://server.example.net/"
        ]
      }
    ],
    "expires_in": 3600,
    "manage": {
      "uri": "https://127.0.0.1:38081/gnap/token/fKrAIY4p4dVqxl57",
      "access_token": {
        "value": "FUBZq6UHqiSaM8lBnhikCI_Vneq47j7N"
      }
    }
  },
  "continue": {
    "access_token": {
      "value": "PF4qnh5wXwM9XVsq5XRmY-IMakPS-j2k"
    },
    "uri": "https://127.0.0.1:38081/gnap/continue/IcbwdMayMDD9qCIKhwha_48o",
    "wait": 5
  }
}
```

Every format carries the same facts. These are the issuer, the audience (the
resource server), the client, the `access` array, the lifetime and the key
binding: the thumbprint of the client's key, so the token is useless without
that key's signature.

`https://server.example.net/` is at or under the `gnapResourceServerUri` of a
registered resource server, `photo-api`, which is why the audience is
`photo-api`. A right that names no registered resource server is refused
`invalid_request`.

### `jwt-signed`

The header's `typ` is `gnap-at+jwt`, a private media type
([GNAP](gnap.md#the-jwt-formats-type) argues it), and is what a resource
server checks. `GNAP` in the payload's `typ` is this service's own marker for
its token register, as `Bearer` is on an OAuth access token.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzM4NCIsInR5cCI6ImduYXAtYXQrand0Iiwia2lkIjoic3Rz…oZLLXuEfE_BwUigAG8sn
```

*Header:*

```json
{
  "alg": "ES384",
  "typ": "gnap-at+jwt",
  "kid": "sts-es384-fe73fc1a",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/616712feff53e0761ccfc5c00175ff497580f53260d03dca531495f8a837e790.pem"
}
```

*Payload:*

```json
{
  "typ": "GNAP",
  "iss": "https://127.0.0.1:38081/gnap",
  "jti": "VZeiEOr9pyCN4_pLbDKeAw",
  "iat": 1798118995,
  "nbf": 1798118995,
  "exp": 1798122595,
  "client_id": "gnap-docs-jwt-signed-classical",
  "access": [
    {
      "type": "photo-api",
      "actions": [
        "read"
      ],
      "locations": [
        "https://server.example.net/"
      ]
    }
  ],
  "status": {
    "status_list": {
      "idx": 2754214,
      "uri": "https://127.0.0.1:38081/status-lists/access-tokens"
    }
  },
  "aud": "photo-api",
  "cnf": {
    "jkt": "uVzf_oD37wr2DNmuDasI-uFfNc2gAiRVCZcSrcah414"
  },
  "grant_id": "E5uEr5Uyns-K9_cGTlaBCl7Y"
}
```

<!-- algorithms -->

**The same token in three algorithms:**

| | `alg` | Signature | Whole token |
|---|---|---|---|
| Classical | `ES384` | 96 bytes | 1,024 characters |
| Hybrid | `ML-DSA-65-ES384` | 3,411 bytes | 5,466 characters |
| Post-quantum | `ML-DSA-65` | 3,309 bytes | 5,322 characters |

*Hybrid, encoded (shortened):*

```text
eyJ0eXAiOiJnbmFwLWF0K2p3dCIsIng1dSI6Imh0dHBzOi8vMTI3LjAuMC4x…oyr5tCMZENOAt0ELh3MF
```

*Header:*

```json
{
  "typ": "gnap-at+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/3d935fbff0b9acd73df6408f7bfc5f49540c5f5298e12638b0f70e8f9c930a37.pem",
  "alg": "ML-DSA-65-ES384",
  "kid": "sts-ml-dsa-65-es384-a88c35be"
}
```

*Post-quantum, encoded (shortened):*

```text
eyJ0eXAiOiJnbmFwLWF0K2p3dCIsIng1dSI6Imh0dHBzOi8vMTI3LjAuMC4x…AAAAAAAAAAAACA8QGiEp
```

*Header:*

```json
{
  "typ": "gnap-at+jwt",
  "x5u": "https://127.0.0.1:38081/pki/chain/default/fc122c3bfb3b156761f0209576dd68a6c7220ab499b768b5ce8521df75c7df33.pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-e47c7439"
}
```

<!-- /algorithms -->

### `jwt-encrypted`

The same JWT inside a JWE. This resource server registered no `gnapJweKey`,
so the JWE is `dir` / `A256GCM` under a key only this service holds, and the
resource server has to introspect it (`POST /gnap/introspect`).

*Encoded (shortened):*

```text
eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiSldUIiwiY3R5…iWQ4IMQ_PK9Su2mld3cw
```

*JWE header:*

```json
{
  "alg": "dir",
  "enc": "A256GCM",
  "typ": "JWT",
  "cty": "JWT"
}
```
The JWT inside is signed in the realm's access token algorithm, so its size
follows that: 1,484 characters with ES384, 7,409 with ML-DSA-65-ES384 and 7,215
with ML-DSA-65. The encryption, `A256GCM`, is symmetric.

### `macaroon`

The V2 binary format (base64url here). It has a location, an identifier and
first-party **caveats**, chained with HMAC-SHA256 under a root key written to
the resource server's entry. The readable strings in it:

```text
https://127.0.0.1:38081/gnap
gnap:v1:_01H4sOKBwy946bQ4jLxgw
gnap:iss=https://127.0.0.1:38081/gnap
gnap:iat=1798118995
gnap:client=gnap-docs-macaroon-classical
gnap:cnf=jkt:ngqUtd-Z_Wv6hIbXsFI9r7i-mHuXdcQDi1NQuQZT1FY
gnap:exp<1798122595
gnap:nbf>=1798118995
gnap:aud=photo-api
gnap:grant=TLnXIsAksColth3XGea1hIxj
gnap:access=W3sidHlwZSI6InBob3RvLWFwaSIsImFjdGlvbnMiOlsicmVhZCJdLCJsb2NhdGlvbnMiOlsiaHR0cHM6Ly9zZXJ2ZXIuZXhhbXBsZS5uZXQvIl19XQ
```

The last caveat's value is the `access` array as base64url JSON.

A macaroon has no public-key signature, so there are no families to show:
HMAC-SHA256 is symmetric, and is not what a quantum computer breaks.

### `biscuit`

A Biscuit v2 token: Protobuf, signed with Ed25519, and carrying Datalog facts
and checks. The root public key is at `/gnap/keys`. The readable strings are
the facts' names and values:

```text
gnap_token
SHolQ7KP7foivCcE93AgMw
issuer
https://127.0.0.1:38081/gnap
issued_at
expires
not_before
audience
photo-api
audience_at
client_instance
gnap-docs-biscuit-classical
access
{"type":"photo-api","actions":["read"],"locations":["https://server.example.net/"]}
access_type
access_action
access_location
https://server.example.net/
grant
iBnrgGKiu4dXoF9C9CAR-KOg
cnf_jkt
SKSOaCRmjPfp8EC5V7XhzRwkov0FpmTU8uQA3vuZVgw
presented_key
```

This service signs a Biscuit with Ed25519, which is classical. There is no
hybrid or post-quantum sample, because the format defines no such algorithm.

### `zcap`

A ZCAP-LD capability, base64url JSON on the wire. It has an `eddsa-jcs-2022`
Data Integrity proof (`gnap.zcapCryptosuite`) whose verification method is
in the controller document at `/gnap/zcap/controller`. The proof repeats the
capability's `@context`; it is shortened here.

```json
{
  "@context": [
    "https://w3id.org/zcap/v1",
    "https://w3id.org/security/data-integrity/v2",
    {
      "@version": 1.1,
      "gnap": "urn:ietf:params:gnap#",
      "gnapIssuer": "gnap:iss",
      "gnapSubject": "gnap:sub",
      "gnapAudience": {
        "@id": "gnap:aud",
        "@type": "@json"
      },
      "gnapClient": "gnap:client",
      "gnapAccess": {
        "@id": "gnap:access",
        "@type": "@json"
      },
      "gnapFlags": {
        "@id": "gnap:flags",
        "@type": "@json"
      },
      "gnapCnf": "gnap:cnf",
      "gnapLabel": "gnap:label",
      "gnapIssuedAt": {
        "@id": "gnap:iat",
        "@type": "@json"
      },
      "gnapNotBefore": {
        "@id": "gnap:nbf",
        "@type": "@json"
      },
      "gnapActor": {
        "@id": "gnap:act",
        "@type": "@json"
      },
      "gnapGrant": "gnap:grant"
    }
  ],
  "id": "urn:gnap:token:_RMJc0JdftQFCcSODxVGug",
  "parentCapability": "urn:zcap:root:urn%3Agnap%3Ars%3Aphoto-api",
  "invocationTarget": "urn:gnap:rs:photo-api",
  "controller": "urn:ietf:params:oauth:jwk-thumbprint:sha-256:DJ4nTr2HqWsd2VEqRQNHL9CGVYM5QB7Ksu5eKaF-rSs",
  "expires": "2026-12-24T14:29:55Z",
  "allowedAction": [
    "read"
  ],
  "gnapIssuer": "https://127.0.0.1:38081/gnap",
  "gnapAudience": [
    "photo-api"
  ],
  "gnapClient": "gnap-docs-zcap-classical",
  "gnapAccess": [
    {
      "type": "photo-api",
      "actions": [
        "read"
      ],
      "locations": [
        "https://server.example.net/"
      ]
    }
  ],
  "gnapFlags": [],
  "gnapCnf": "jkt:DJ4nTr2HqWsd2VEqRQNHL9CGVYM5QB7Ksu5eKaF-rSs",
  "gnapIssuedAt": 1798118995,
  "gnapNotBefore": 1798118995,
  "gnapGrant": "mEjEW0MSCV69gOpvXQ0SecTn",
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-24T13:29:55Z",
    "verificationMethod": "https://127.0.0.1:38081/gnap/zcap/controller#sts-eddsa-ac5f1b8c",
    "proofPurpose": "capabilityDelegation",
    "capabilityChain": [
      "urn:zcap:root:urn%3Agnap%3Ars%3Aphoto-api"
    ],
    "@context": [
      "https://w3id.org/zcap/v1",
      "https://w3id.org/security/data-integrity/v2",
      {
        "@version": 1.1,
        "gnap": "urn:ietf:params:gnap#",
        "gnapIssuer": "gnap:iss",
        "gnapSubject": "gnap:sub",
        "gnapAudience": {
          "@id": "gnap:aud",
          "@type": "@json"
        },
        "gnapClient": "gnap:client",
        "gnapAccess": {
          "@id": "gnap:access",
          "@type": "@json"
        },
        "gnapFlags": {
          "@id": "gnap:flags",
          "@type": "@json"
        },
        "gnapCnf": "gnap:cnf",
        "gnapLabel": "gnap:label",
        "gnapIssuedAt": {
          "@id": "gnap:iat",
          "@type": "@json"
        },
        "gnapNotBefore": {
          "@id": "gnap:nbf",
          "@type": "@json"
        },
        "gnapActor": {
          "@id": "gnap:act",
          "@type": "@json"
        },
        "gnapGrant": "gnap:grant"
      }
    ],
    "proofValue": "z63emaAaaVRnyzGECriATTfHadBxUzr5eZTe7SuUqTV7hoUxxUw6ma87X96sc2sAeq1gdFhmFD3nmup4ahf4D4Vsp"
  }
}
```
**Post-quantum:** `gnap.zcapCryptosuite` set to `mldsa44-jcs-2024` signs the same
capability with ML-DSA-44. It is 7,192 characters against 2,996. No hybrid Data
Integrity cryptosuite exists. Its proof, without the repeated `@context`:

```json
{
  "type": "DataIntegrityProof",
  "cryptosuite": "mldsa44-jcs-2024",
  "created": "2026-12-24T13:30:21Z",
  "verificationMethod": "https://127.0.0.1:38081/gnap/zcap/controller#sts-ml-dsa-44-654f80e5",
  "proofPurpose": "capabilityDelegation",
  "capabilityChain": [
    "urn:zcap:root:urn%3Agnap%3Ars%3Aphoto-api"
  ],
  "proofValue": "uQZGjoE-eP2_Kp13TcDcT47kLdGnTe_Lu60L1cp1\u2026"
}
```

## SPIFFE SVIDs

From the SPIFFE Workload API over TCP (`spiffe.workloadPort`, 8092) with the
`workload.spiffe.io: true` metadata header. Development mode created a
registration entry for the unattested caller (`spiffe.autoCreateEntries`), so
the SPIFFE ID is `spiffe://example.org/workload`.

### JWT-SVID (`FetchJWTSVID`, audience `https://api.example.org`)

Signed with the trust domain's own JWT authority, which the trust bundle at
`GET /spiffe/bundle` publishes. It is not the OAuth key.

*Encoded (shortened):*

```text
eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNwaWZmZS1ZSW9L…TSAePtOoUQ5uwH-sFL4Q
```

*Header:*

```json
{
  "alg": "ES256",
  "typ": "JWT",
  "kid": "spiffe-YIoKUzWgGBhBSOef"
}
```

*Payload:*

```json
{
  "sub": "spiffe://example.org/workload",
  "aud": "https://api.example.org",
  "exp": 1798119471,
  "iat": 1798119171,
  "jti": "frwyEKSH2HOU3ZXq"
}
```
**JWT-SVIDs are classical only.** The JWT-SVID specification lists the
algorithms a verifier must accept, and none is post-quantum.
`spiffe.jwtKeyType` chooses among ES256, ES384, ES512 and RS256.

### X509-SVID (`FetchX509SVID`)

The SPIFFE ID is the only URI SAN. The subject is SPIRE's `C=US, O=SPIRE`,
the lifetime is one hour, and the issuer is the realm's *SPIFFE* Issuing CA.

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            47:23:5d:14:3f:c0:34:65:a6:9b:59:6e:b5:24:32:b3
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: CN = iya-sts SPIFFE Issuing CA (default), O = iya-sts
        Validity
            Not Before: Dec 24 13:32:51 2026 GMT
            Not After : Dec 24 14:32:51 2026 GMT
        Subject: C = US, O = SPIRE
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    …
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage:
                TLS Web Server Authentication, TLS Web Client Authentication
            X509v3 Subject Alternative Name:
                URI:spiffe://example.org/workload
            X509v3 Subject Key Identifier:
                F3:75:86:E6:49:D1:3C:2E:73:23:BF:65:B2:51:7E:87:CC:B0:41:98
            X509v3 Authority Key Identifier:
                BB:8B:18:08:EC:D1:59:5F:60:3F:7F:D5:E5:7D:E5:EC:DA:27:97:03
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA256 | 523 bytes |
| Hybrid | ecdsa-with-SHA256 and ML-DSA-65 | 3,873 bytes |
| Post-quantum | ML-DSA-65 | 3,764 bytes |

<!-- /algorithms -->

## X.509 certificates, CRLs and OCSP

Everything hangs from one Root CA, with an Intermediate per realm and an
Issuing CA per use ([PKI](pki.md)). Each leaf carries its CRL distribution
points (HTTP and LDAP) and an OCSP responder in its AIA. Those point at the
plain-HTTP revocation listener (`pki.httpPort`, 8082). A container is told its
published name and ports with `pki.distributionBaseUrl` and
`pki.distributionPort`; this one was not, so its certificates say
`localhost:8082`.

The algorithm of an authority is fixed when it is built: `pki.keyAlgorithm`
chooses its key, and `pki.alternativeKeyAlgorithm` adds a second, ML-DSA one,
which signs every certificate again (ITU-T X.509 clause 9.8). The first is what
makes the post-quantum samples below and the second the hybrid ones. A hybrid
certificate is an ordinary classical one to software that does not know the
three extensions it adds, *Subject Alternative Public Key Info*,
*Alternative Signature Algorithm* and *Alternative Signature Value*.
**A CRL and an OCSP response are not signed twice**: under a hybrid authority
they are signed classically alone. The *subject's* own key is whatever the
applicant sent, so a leaf's public key can be classical under any of them.
Two classical authorities do not have the EC P-384 key: the TLS and SCEP ones
are RSA, and the SPIFFE one is EC P-256.

### Root CA

`GET /pki/ca/service/root.cer` (DER). Self-signed, valid for twenty years.

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            38:0b:24:fd:e5:00:46:7d:32:9a:09:be:d2:ac:c7:05
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = iya-sts Root CA, O = iya-sts
        Validity
            Not Before: Dec 24 13:32:36 2026 GMT
            Not After : Dec 24 13:32:36 2046 GMT
        Subject: CN = iya-sts Root CA, O = iya-sts
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    …
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Key Usage: critical
                Digital Signature, Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier:
                03:D7:67:4C:FA:29:7C:17:D5:2B:70:28:B2:68:C8:C0:F5:9F:9A:7F
            X509v3 Authority Key Identifier:
                03:D7:67:4C:FA:29:7C:17:D5:2B:70:28:B2:68:C8:C0:F5:9F:9A:7F
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA384 | 506 bytes |
| Hybrid | ecdsa-with-SHA384 and ML-DSA-65 | 5,846 bytes |
| Post-quantum | ML-DSA-65 | 5,570 bytes |

<!-- /algorithms -->

### JOSE signing certificate (the key behind every JWT above)

The first certificate in the `x5u` chain of every JWT on this page.
`GET /pki/chain/default/{sha256}.pem` returns the leaf, the *JOSE Signing* CA,
the realm's Intermediate and the Root:

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            17:b9:ef:63:cc:35:71:61:64:54:88:fe:f1:64:bf:3e
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = iya-sts JOSE Signing CA (default), O = iya-sts
        Validity
            Not Before: Dec 24 13:32:38 2026 GMT
            Not After : Dec 24 13:32:38 2027 GMT
        Subject: CN = JOSE signing (P-384), O = iya-sts
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    …
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature, Non Repudiation
            X509v3 Subject Key Identifier:
                D6:D5:53:B6:7D:88:11:B0:11:95:DB:82:04:42:BC:01:CF:84:B2:FD
            X509v3 Authority Key Identifier:
                53:2D:5B:93:34:43:DC:86:94:85:0C:D1:19:30:1C:4A:C5:59:0C:28
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://localhost:8082/pki/crl/default/jose.crl

                Full Name:
                  URI:ldap://localhost:389/cn=jose,ou=crl,dc=example,dc=com?certificateRevocationList;binary

            Authority Information Access:
                OCSP - URI:http://localhost:8082/pki/ocsp/default/jose
                CA Issuers - URI:http://localhost:8082/pki/ca/default/jose.cer
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA384 | 824 bytes |
| Hybrid | ecdsa-with-SHA384 and ML-DSA-65 | 4,175 bytes |
| Post-quantum | ML-DSA-65 | 4,035 bytes |

<!-- /algorithms -->

### TLS server certificate

What the main port presents, issued by the *TLS* Issuing CA under the
process Intermediate. The same certificate is served on LDAPS 636 and the
debugger's listener.

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            37:3e:e6:9a:08:32:ce:30:77:81:4f:9f:f4:d1:a2:d3
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN = iya-sts TLS Issuing CA (Process), O = iya-sts
        Validity
            Not Before: Dec 24 13:32:37 2026 GMT
            Not After : Dec 24 13:32:37 2027 GMT
        Subject: CN = localhost, O = iya-sts
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
                Modulus:
                    …
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment
            X509v3 Extended Key Usage:
                TLS Web Server Authentication
            X509v3 Subject Alternative Name:
                DNS:localhost, DNS:sts, DNS:sts-mock, DNS:sts.example.com, IP Address:127.0.0.1
            X509v3 Subject Key Identifier:
                15:77:66:8E:C1:B7:25:12:20:EF:04:84:5B:62:22:5F:F2:6E:B8:BB
            X509v3 Authority Key Identifier:
                EE:3B:28:47:C2:B2:BE:2A:F5:FB:59:38:EC:22:A0:8B:25:E3:2B:CE
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://localhost:8082/pki/crl/process/tls.crl

                Full Name:
                  URI:ldap://localhost:389/cn=tls,ou=process,ou=crl,dc=example,dc=com?certificateRevocationList;binary

            Authority Information Access:
                OCSP - URI:http://localhost:8082/pki/ocsp/process/tls
                CA Issuers - URI:http://localhost:8082/pki/ca/process/tls.cer
    Signature Algorithm: sha256WithRSAEncryption
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | sha256WithRSAEncryption | 1,360 bytes |
| Hybrid | sha256WithRSAEncryption and ML-DSA-65 | 4,709 bytes |
| Post-quantum | ML-DSA-65 | 4,285 bytes |

<!-- /algorithms -->

### A certificate issued over EST

`POST /.well-known/est/simpleenroll` with a PKCS#10 request for `CN=alice` and
Basic authentication as `alice`. The response is a base64 PKCS#7
`certs-only`. The subject is built from the directory entry, not from the
request. The SAN is the person's URN, and the EKU is client authentication.
ACME and SCEP issue from the same core, under their own Issuing CAs.

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout alice.key -subj /CN=alice -outform DER | base64 -w0 > alice.csr.b64
curl -u alice:x -X POST https://127.0.0.1:38081/.well-known/est/simpleenroll \
  -H 'content-type: application/pkcs10' -H 'content-transfer-encoding: base64' \
  --data-binary @alice.csr.b64
```

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            42:76:2b:7e:5c:c5:9f:57:7d:88:4d:ae:3f:34:c1:85
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = iya-sts EST Issuing CA (default), O = iya-sts
        Validity
            Not Before: Dec 24 13:32:48 2026 GMT
            Not After : Dec 24 13:32:48 2027 GMT
        Subject: CN = alice, O = iya-sts
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    …
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment
            X509v3 Extended Key Usage:
                TLS Web Client Authentication
            X509v3 Subject Alternative Name:
                URI:urn:sts:person:alice
            X509v3 Subject Key Identifier:
                5C:5A:4C:CB:A8:80:45:EE:74:1D:E5:7A:97:C6:6A:6C:EC:9E:CC:E2
            X509v3 Authority Key Identifier:
                9F:4E:7A:F9:0D:9E:8A:01:A4:C4:14:59:13:3B:E8:91:5A:3B:53:F8
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://localhost:8082/pki/crl/default/est.crl

                Full Name:
                  URI:ldap://localhost:389/cn=est,ou=crl,dc=example,dc=com?certificateRevocationList;binary

            Authority Information Access:
                OCSP - URI:http://localhost:8082/pki/ocsp/default/est
                CA Issuers - URI:http://localhost:8082/pki/ca/default/est.cer
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA384 | 830 bytes |
| Hybrid | ecdsa-with-SHA384 and ML-DSA-65 | 4,180 bytes |
| Post-quantum | ML-DSA-65 | 4,040 bytes |

<!-- /algorithms -->

### A certificate issued over ACME

ACME (RFC 8555) at `/enroll/acme/directory`. The account
is bound for life to a person or application by an External Account Binding
key (`POST /admin-api/acme/create-eab`, or the person's own at
`/portal/certificates`). The identifier here is a `permanent-identifier` naming
the person, so the order is `ready` at once and there is
no challenge to answer. A DNS name has to be registered on the entry first.
The certificate profile is chosen with the order's `profile` member,
from the nine the directory lists in `meta.profiles`.

*The order, and the order after `finalize`:*

```json
{
  "order": {
    "status": "ready",
    "expires": "2026-12-25T13:32:49.594Z",
    "identifiers": [
      {
        "type": "permanent-identifier",
        "value": "alice"
      }
    ],
    "profile": "tls-client",
    "authorizations": [
      "https://127.0.0.1:38081/enroll/acme/authz/fWEgsTxmcin2J86AZO0T"
    ],
    "finalize": "https://127.0.0.1:38081/enroll/acme/order/_0ntR6Z4OXS9ArripHSr/finalize"
  },
  "finalized": {
    "status": "valid",
    "expires": "2026-12-25T13:32:49.594Z",
    "identifiers": [
      {
        "type": "permanent-identifier",
        "value": "alice"
      }
    ],
    "profile": "tls-client",
    "authorizations": [
      "https://127.0.0.1:38081/enroll/acme/authz/fWEgsTxmcin2J86AZO0T"
    ],
    "finalize": "https://127.0.0.1:38081/enroll/acme/order/_0ntR6Z4OXS9ArripHSr/finalize",
    "certificate": "https://127.0.0.1:38081/enroll/acme/cert/NNzCfLcyYsuTHOqS8pi4"
  }
}
```

The download is `application/pem-certificate-chain`: the leaf, the ACME
Issuing CA and the realm Intermediate, without the Root. The leaf:

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            07:ab:01:c0:18:73:59:b3:c5:71:11:7f:67:15:e4:9c
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = iya-sts ACME Issuing CA (default), O = iya-sts
        Validity
            Not Before: Dec 24 13:32:50 2026 GMT
            Not After : Mar 24 13:32:50 2027 GMT
        Subject: CN = alice, O = iya-sts
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    …
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment
            X509v3 Extended Key Usage:
                TLS Web Client Authentication
            X509v3 Subject Alternative Name:
                URI:urn:sts:person:alice
            X509v3 Subject Key Identifier:
                EB:BF:9F:0A:FF:E8:86:CB:96:73:C1:1E:13:0F:BE:40:8A:49:EC:4B
            X509v3 Authority Key Identifier:
                4B:BE:2F:B5:BD:51:25:D5:05:7C:FD:B5:5C:57:91:04:F6:DF:5D:22
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://localhost:8082/pki/crl/default/acme.crl

                Full Name:
                  URI:ldap://localhost:389/cn=acme,ou=crl,dc=example,dc=com?certificateRevocationList;binary

            Authority Information Access:
                OCSP - URI:http://localhost:8082/pki/ocsp/default/acme
                CA Issuers - URI:http://localhost:8082/pki/ca/default/acme.cer
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA384 | 836 bytes |
| Hybrid | ecdsa-with-SHA384 and ML-DSA-65 | 4,184 bytes |
| Post-quantum | ML-DSA-65 | 4,045 bytes |

<!-- /algorithms -->

### A certificate issued over SCEP

SCEP (RFC 8894) at `/enroll/scep`. The device gets the
RA certificate with `GetCACert`, then sends a `PKIOperation`. That is a CMS
SignedData, signed with a throwaway self-signed key, around an EnvelopedData
encrypted to the RA, which holds a PKCS#10 request with a **challenge
password**. The challenge is single-use, from
`POST /admin-api/scep/create-challenge` or the person's own at
`/portal/certificates`.

```json
{
  "id": "scep-p-YWxpY2U-a162bb33500056e9",
  "challenge": "scep-p-YWxpY2U-a162bb33500056e9.6UVplHrIyXhJcrZ0aR4lYYsLLXZOnOib",
  "profile": "tls-client",
  "expiresAt": "2026-12-24T14:32:50.211Z",
  "target": {
    "kind": "person",
    "id": "alice"
  },
  "entryUri": "urn:sts:person:alice",
  "url": "https://127.0.0.1:38081/enroll/scep/tls-client"
}
```

The reply is a `CertRep`: a SignedData from the RA whose signed attributes
say `messageType` 3, `pkiStatus` 0 (SUCCESS), the request's
`transactionID`, and a `recipientNonce` echoing its `senderNonce`. Inside
is an EnvelopedData, encrypted back to the requester's self-signed key,
that holds a degenerate certs-only PKCS#7 with the certificate:

```text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            36:2a:8c:7b:7d:d9:85:df:99:b0:19:c8:f9:a1:68:33
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN = iya-sts SCEP Issuing CA (default), O = iya-sts
        Validity
            Not Before: Dec 24 13:32:50 2026 GMT
            Not After : Dec 24 13:32:50 2027 GMT
        Subject: CN = alice, O = iya-sts
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (3072 bit)
                Modulus:
                    …
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment
            X509v3 Extended Key Usage:
                TLS Web Client Authentication
            X509v3 Subject Alternative Name:
                URI:urn:sts:person:alice
            X509v3 Subject Key Identifier:
                75:8D:B5:2E:CB:58:E2:1E:E9:F6:D8:2F:47:6A:C5:A1:8E:75:FC:5D
            X509v3 Authority Key Identifier:
                8E:A3:85:4C:A2:D1:B5:C0:57:8E:75:AE:69:A8:4B:2F:97:06:A6:05
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://localhost:8082/pki/crl/default/scep.crl

                Full Name:
                  URI:ldap://localhost:389/cn=scep,ou=crl,dc=example,dc=com?certificateRevocationList;binary

            Authority Information Access:
                OCSP - URI:http://localhost:8082/pki/ocsp/default/scep
                CA Issuers - URI:http://localhost:8082/pki/ca/default/scep.cer
    Signature Algorithm: sha256WithRSAEncryption
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | sha256WithRSAEncryption | 1,451 bytes |
| Hybrid | sha256WithRSAEncryption and ML-DSA-65 | 4,800 bytes |
| Post-quantum | ML-DSA-65 | 4,376 bytes |

<!-- /algorithms -->

### CRL

`GET http://localhost:8082/pki/crl/default/jose.crl` (DER), signed by the CA
it lists for. It lasts `pki.crlLifetimeMinutes` (60), and its CRL number is a
timestamp in milliseconds.

```text
Certificate Revocation List (CRL):
        Version 2 (0x1)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = iya-sts JOSE Signing CA (default), O = iya-sts
        Last Update: Dec 24 13:32:52 2026 GMT
        Next Update: Dec 24 14:32:52 2026 GMT
        CRL extensions:
            X509v3 CRL Number:
                1798119172584
            X509v3 Authority Key Identifier:
                53:2D:5B:93:34:43:DC:86:94:85:0C:D1:19:30:1C:4A:C5:59:0C:28
No Revoked Certificates.
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA384 | 288 bytes |
| Hybrid | ecdsa-with-SHA384 | 287 bytes |
| Post-quantum | ML-DSA-65 | 3,498 bytes |

<!-- /algorithms -->

### OCSP response

For the JOSE signing certificate, from that CA's responder
(`http://localhost:8082/pki/ocsp/default/jose`). The responder is the CA
itself, named by key hash, and it echoes the request's nonce.

```bash
openssl ocsp -issuer jose-ca.pem -cert jose-leaf.pem \
  -url http://localhost:8082/pki/ocsp/default/jose -resp_text
```

```text
OCSP Response Data:
    OCSP Response Status: successful (0x0)
    Response Type: Basic OCSP Response
    Version: 1 (0x0)
    Responder Id: 532D5B933443DC8694850CD119301C4AC5590C28
    Produced At: Dec 24 13:32:52 2026 GMT
    Responses:
    Certificate ID:
      Hash Algorithm: sha1
      Issuer Name Hash: B57C2B5DE80A48DB3A237D30EDB0F6E1B6850217
      Issuer Key Hash: 532D5B933443DC8694850CD119301C4AC5590C28
      Serial Number: 17B9EF63CC357161645488FEF164BF3E
    Cert Status: good
    This Update: Dec 24 13:32:52 2026 GMT
    Next Update: Dec 24 14:32:52 2026 GMT

    Response Extensions:
        OCSP Nonce:
            041077293D3ABE6F6C2749C5714421A62BBC
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        …
```

<!-- algorithms -->

| Authorities | Signed with | Size (DER) |
|---|---|---|
| Classical | ecdsa-with-SHA384 | 1,236 bytes |
| Hybrid | ecdsa-with-SHA384 | 6,571 bytes |
| Post-quantum | ML-DSA-65 | 9,509 bytes |

<!-- /algorithms -->

## Kerberos tickets, keytabs and SPNEGO

Kerberos tickets are sealed with symmetric keys (AES), and so have no
signature algorithm and no post-quantum form to show.

### Tickets

*Earlier capture (see the note at the top).*

From the KDC on port 88 with MIT Kerberos. In development mode every user
shares one password, `password!` (`krb5.userPassword`). A ticket is ASN.1 DER.
Its `enc-part`, which holds the session key, the client name, the times and
the authorization data, is encrypted under the *service's* long-term key, so
only the service can read it.

```bash
# krb5.conf: [realms] EXAMPLE.COM = { kdc = <host>:88 }
kinit alice@EXAMPLE.COM          # AS-REQ  -> a TGT for krbtgt/EXAMPLE.COM
kvno HTTP/localhost@EXAMPLE.COM  # TGS-REQ -> a service ticket
klist -e -f
```

```text
Default principal: alice@EXAMPLE.COM

Valid starting       Expires              Service principal
09/22/2026 13:57:02  09/22/2026 23:57:02  krbtgt/EXAMPLE.COM@EXAMPLE.COM
	Flags: IA, Etype (skey, tkt): aes256-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96
09/22/2026 13:57:02  09/22/2026 23:57:02  HTTP/localhost@EXAMPLE.COM
	Flags: A, Etype (skey, tkt): aes256-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96
```

The service ticket for `HTTP/localhost`, as `openssl asn1parse` reads it.
It is `Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno [0] 5, realm [1],
sname [2] { name-type 1 (NT-PRINCIPAL), name-string }, enc-part [3] {
etype [0] 18 (aes256-cts-hmac-sha1-96), kvno [1] 3, cipher [2] } }`
([RFC 4120 section 5.3](https://www.rfc-editor.org/rfc/rfc4120#section-5.3)):

```text
    0:d=0  hl=4 l=1170 cons: appl [ 1 ]
    4:d=1  hl=4 l=1166 cons:  SEQUENCE
    8:d=2  hl=2 l=   3 cons:   cont [ 0 ]
   10:d=3  hl=2 l=   1 prim:    INTEGER           :05
   13:d=2  hl=2 l=  13 cons:   cont [ 1 ]
   15:d=3  hl=2 l=  11 prim:    GENERALSTRING  EXAMPLE.COM
   28:d=2  hl=2 l=  28 cons:   cont [ 2 ]
   30:d=3  hl=2 l=  26 cons:    SEQUENCE
   32:d=4  hl=2 l=   3 cons:     cont [ 0 ]
   34:d=5  hl=2 l=   1 prim:      INTEGER           :01
   37:d=4  hl=2 l=  19 cons:     cont [ 1 ]
   39:d=5  hl=2 l=  17 cons:      SEQUENCE
   41:d=6  hl=2 l=   4 prim:       GENERALSTRING  HTTP
   47:d=6  hl=2 l=   9 prim:       GENERALSTRING  localhost
   58:d=2  hl=4 l=1112 cons:   cont [ 3 ]
   62:d=3  hl=4 l=1108 cons:    SEQUENCE
   66:d=4  hl=2 l=   3 cons:     cont [ 0 ]
   68:d=5  hl=2 l=   1 prim:      INTEGER           :12
   71:d=4  hl=2 l=   3 cons:     cont [ 1 ]
   73:d=5  hl=2 l=   1 prim:      INTEGER           :03
   76:d=4  hl=4 l=1094 cons:     cont [ 2 ]
   80:d=5  hl=4 l=1090 prim:      OCTET STRING      [HEX DUMP]:93D80E21FD7CA924FF5486C8…
```

The same ticket, wrapped in an AP-REQ inside a SPNEGO token, is what a
browser sends to `/authn/spnego` in `Authorization: Negotiate …`; the
[SPNEGO tokens](#spnego-tokens) below show one.

### Keytab

*Earlier capture (see the note at the top).*

An MIT keytab for a service principal, returned once
(base64) when an administrator creates or rotates it:

```bash
curl -X POST https://127.0.0.1:38081/admin-api/kerberos/principals/create-service \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"spn":"HTTP/app.example.com"}'
# .keytab is base64 in the reply; decode it, then:
klist -k -t -e -K HTTP_app.example.com.kvno3.keytab
```

```text
Keytab name: FILE:HTTP_app.example.com.kvno3.keytab
KVNO Timestamp           Principal
---- ------------------- ------------------------------------------------------
   3 09/22/2026 14:14:31 HTTP/app.example.com@EXAMPLE.COM (aes256-cts-hmac-sha1-96)  (0x3abb449a2e9a…)
   3 09/22/2026 14:14:31 HTTP/app.example.com@EXAMPLE.COM (aes128-cts-hmac-sha1-96)  (0x0b956665c16e…)
   3 09/22/2026 14:14:31 HTTP/app.example.com@EXAMPLE.COM (aes256-cts-hmac-sha384-192)  (0x160e0c189bb0…)
   3 09/22/2026 14:14:31 HTTP/app.example.com@EXAMPLE.COM (aes128-cts-hmac-sha256-128)  (0xf656e6175626…)
   3 09/22/2026 14:14:31 HTTP/app.example.com@EXAMPLE.COM (DEPRECATED:arcfour-hmac)  (0xd37871190f92…)
```

The key version is `krb5.kvno` (3) for every principal built from
configuration. One key per `krb5.enctypes` entry. The list includes RC4 by
default in development mode, as above; in product mode it never does, and no
keytab carries an RC4 key there
([#182](https://github.com/rcbj/iya-sts/issues/182)).

### SPNEGO tokens

*Earlier capture (see the note at the top).*

`curl --negotiate` against the SPNEGO-protected page (`/spnego/protected`,
the development companion's since #595), with a
TGT from `kinit` as above. The request's `Authorization: Negotiate` carries
a **NegTokenInit** (RFC 4178) wrapping the Kerberos AP-REQ:

```text
    0:d=0  hl=4 l=1470 cons: appl [ 0 ]
    4:d=1  hl=2 l=   6 prim:  OBJECT            :1.3.6.1.5.5.2
   12:d=1  hl=4 l=1458 cons:  cont [ 0 ]
   16:d=2  hl=4 l=1454 cons:   SEQUENCE
   20:d=3  hl=2 l=  13 cons:    cont [ 0 ]
   22:d=4  hl=2 l=  11 cons:     SEQUENCE
   24:d=5  hl=2 l=   9 prim:      OBJECT            :1.2.840.113554.1.2.2
   35:d=3  hl=4 l=1435 cons:    cont [ 2 ]
   39:d=4  hl=4 l=1431 prim:     OCTET STRING      [HEX DUMP]:6082059306092A864886F71201020201006E8205…
```

`1.3.6.1.5.5.2` is SPNEGO and `1.2.840.113554.1.2.2` is the Kerberos
mechanism. The octet string is the GSS-wrapped AP-REQ, which holds the
service ticket for `HTTP/localhost`. The 200 response's
`WWW-Authenticate: Negotiate` carries a **NegTokenResp**: `negState` 0
(accept-completed), the mechanism, the AP-REP for mutual authentication, and
a `mechListMIC`:

```text
    0:d=0  hl=3 l= 215 cons: cont [ 1 ]
    3:d=1  hl=3 l= 212 cons:  SEQUENCE
    6:d=2  hl=2 l=   3 cons:   cont [ 0 ]
    8:d=3  hl=2 l=   1 prim:    ENUMERATED        :00
   11:d=2  hl=2 l=  11 cons:   cont [ 1 ]
   13:d=3  hl=2 l=   9 prim:    OBJECT            :1.2.840.113554.1.2.2
   24:d=2  hl=3 l= 159 cons:   cont [ 2 ]
   27:d=3  hl=3 l= 156 prim:    OCTET STRING      [HEX DUMP]:60819906092A864886F71201020202006F818930…
  186:d=2  hl=2 l=  30 cons:   cont [ 3 ]
  188:d=3  hl=2 l=  28 prim:    OCTET STRING      [HEX DUMP]:040405FFFFFFFFFF0000000000000000CFC78F39…
```

## Second factors: TOTP and recovery codes

*Earlier capture (see the note at the top).*

Neither is a token a client sees. They are secrets a
**person** is shown once, on `/portal/mfa`, after signing in to the portal.

### TOTP secret (RFC 6238)

*Set one up* shows a QR code and the same values for typing in by hand.
Nothing is stored until a code computed from the secret is typed back.
This one was confirmed with a code computed from the secret below:

```text
Secret     OFCZ JCEU QJ4E DKF3 V3HD 3CDI NI6P Q6BZ   (base32, 160 bits)
Account    alice
Issuer     127.0.0.1:38081 (default)
Type       Time based
Algorithm  HMAC-SHA-1
Digits     6
Period     30 seconds
```

The QR code is drawn on the server as SVG, and encodes the same values as
an `otpauth://totp/…` key URI.

### Recovery codes

*Generate recovery codes* shows a set of ten, once. It is stored only when
the person confirms, and then only as one scrypt hash per code. Each code
works once, in place of the second factor. Dashes and case are ignored.

```text
27RIH-VXXXL  2B2DC-QAURI  2EOBM-YYFIF  SWVG7-HA4KP  G2CPX-EO426
ANIX7-K46ZZ  TZ3QJ-PFAKS  76PY3-OZFXB  QIF7B-OSI3G  JS54N-7PT4F
```

## Opaque values

Some things this service issues are deliberately **not** self-describing.
They are random handles to a record on the server, and decoding one tells a
client nothing. They are the same in every algorithm:

| Value | Sample | Where |
|---|---|---|
| OAuth authorization code | `qVqFgarG41wqzJk_HdOcC9ZJoLT5iY4A` | the `code` on the redirect back to the client |
| Stream id (SSF) | `ssf-4CjOiyKch_W6IEaK` | `POST /ssf/stream` |
| GNAP token management access token | `AkHGlBseiXqlFhuJACFCtlbncsWs3NJT` | `access_token.manage` in a grant response |
| PAR `request_uri` (RFC 9126) | `urn:ietf:params:oauth:request_uri:pvwZ_Imv1VRnaDzuj1o-5eGh4TLepK1VaMHCjmSIWf4` | `POST /oauth2/par`; lives 60 seconds and is spent at `/oauth2/authorize` |
| Client secret | `n7_Cj7ojyhHHACI1J2IR7Kj9B9XIt_3K` | `POST /oauth2/register` with `client_secret_basic` |
| Registration access token (RFC 7592) | `lSSLd0otQHaXcF8OPP4Byjys_yc6J60o` | the same response, for `GET`/`PUT`/`DELETE` on `registration_client_uri` |
| OpenID4VCI `c_nonce` | `SL6XJugFSq0gDJHubS2J3Foc2lxdIDZ9` | `POST /oid4vci/nonce`; goes in the key proof's `nonce` |
| OpenID4VCI pre-authorized code and Transaction Code | `pnX0EbzFOr_b9Mx4SI8LQFP0uewrC4uh`, `90757` | a cross-device Credential Offer (above) |
| Password reset token | `LoxEJXPnfjFc3c-70gD-KOBT4HWQ0g7KjJKuttojU18` | `POST /admin-api/users/issue-password-reset` returns `https://…/portal/reset-password?user=alice&token=…`; shown once, stored hashed |
| Session `sid` | `sHiKmHBkOJ6bjKXM-TnFoHzZPEPIzHS7` | the ID Token's `sid`, the SAML `SessionIndex`, CAEP's session subject |

## Related

* [Accepted tokens](accepted-tokens.md): which door accepts which of these.
* [OAuth 2.0 and OpenID Connect](oauth-oidc.md),
  [Security profiles](oauth-security.md): what changes the access token and
  ID Token (DPoP's `cnf.jkt`, mTLS's `cnf.x5t#S256`, encrypted ID Tokens).
* [SAML 2.0 Web Browser SSO](saml2-sso.md), [SAML 1.1](saml11.md),
  [WS-Trust](ws-trust.md), [WS-Federation](ws-federation.md).
* [Shared Signals](shared-signals.md), [CAEP events](caep-events.md).
* [OpenID4VCI and status lists](oid4vci.md), [GNAP](gnap.md),
  [SPIFFE](spiffe.md), [PKI](pki.md), [EST](est.md),
  [Kerberos and SPNEGO](kerberos.md).
