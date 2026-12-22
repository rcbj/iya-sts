---
title: "WS-Trust: a PEM pasted as an application's encryption certificate is read"
kind: fixed
issue: 2666
pr: 2667
---
* **An application's WS-Trust encryption certificate
  (`wstrustEncryptionCertificate`) may be pasted as a PEM in the console.**
  The field is one line, so a pasted PEM lost its line breaks, and every
  encrypted response to that application was refused as "not a
  certificate" (`STS-WSTRUST-0077`). The certificate is now read whether
  its line breaks are there or not, as base64 DER always was. A pasted
  chain is read as its first certificate.
