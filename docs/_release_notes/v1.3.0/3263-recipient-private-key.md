---
title: "A private key pasted with an encryption certificate is refused, and never sent"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
If an application's encryption certificate was entered together with its private
key, that key was stored and then sent inside every token encrypted to the
application. Tokens now carry the certificate alone, and an application's
fields refuse a private key. **Check the `samlEncryptionCertificate` of your
applications: if any holds a private key, replace that key pair and enter the
new certificate alone.**
