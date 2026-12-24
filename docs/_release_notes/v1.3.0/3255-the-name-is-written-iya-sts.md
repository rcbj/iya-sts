---
title: "The product's name is written Iya-STS everywhere"
kind: changed
issue: 3255
pr: 3260
---

The console, the portal, the sign-in, the reports application, the home page,
the remote enforcement point's page, the logo and the API documents wrote the
name in four ways. It is now Iya-STS in all of them, in every language.

**Two settings have a new default**: `webauthn.rpName`, now `Iya-STS`, which a
browser shows when a passkey is made, and `oid4vci.issuerDisplayName`, now
`Iya-STS Credential Issuer`, which a wallet shows and the credential issuers'
trusted list names as its operator. A value you set stays. So does a passkey
made earlier, with the name its device stored: a passkey is bound to the
domain, not to this name. The trusted list is signed again, with the next
sequence number, the first time it is asked for. While nodes of both releases
run during a rolling upgrade, it is signed again whenever the other name is
asked for, until every node runs this release.

To keep the older names, set them:

```bash
STS_WEBAUTHN_RP_NAME="IYA STS"
OID4VCI_ISSUER_DISPLAY_NAME="Iya STS Credential Issuer"
```

`oid4vci.mdocIssuingAuthority` keeps its default, because the certificates of
the mdoc issuing authority carry it. The test message of the audit export is
unchanged too. Identifiers such as `iya-sts` in image names, client ids and
URNs are not affected.

A client that compares the `vendorName` of the LDAP root DSE, or the title of
an OpenAPI document, sees the new spelling.
