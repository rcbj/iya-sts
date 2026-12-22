---
title: "MIT Kerberos's kvno -U (S4U2Self) is accepted"
kind: fixed
issue: 2704
pr: 2706
---

The KDC checked an S4U2Self request's PA-S4U-X509-USER checksum under the
TGT session key only. [MS-SFU] 2.2.2 keys it with the TGS-REQ
Authenticator's subkey when the request carries one, and MIT Kerberos's
`kvno -U` always sends one, so every MIT S4U2Self was refused with
`KRB_AP_ERR_MODIFIED` (`STS-KRB-0171`). The KDC now verifies the checksum,
and signs the reply's copy, under the subkey when one is present and under
the TGT session key otherwise. A client that sends no subkey is unaffected.
