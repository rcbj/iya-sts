---
title: "The portal's SSH and OpenPGP tabs take a file, offer a download, and open each certificate"
kind: changed
issue: 2316
pr: 2317
---

On **Tokens and keys → SSH user certificates**, the public-key box takes a
file. An OpenSSH public key, one authorized-key line, or a PEM public key
becomes the one line the issuer accepts. The certificate just issued can be
saved as `ssh-user-cert.pub`, and as `ssh-user-cert-pqc.pub` when a
post-quantum sibling was issued. Each serial opens its details.

On **Tokens and keys → OpenPGP and S/MIME**, the public key, the signed
challenge, the S/MIME certificate, and the ML-KEM public key each take a
file. The S/MIME certificate you already hold can be saved as `smime.pem`,
and its subject opens the same details view. The `gpg` and `openssl`
recipes stay folded until you open them.

The hardware-token table and the SSH user certificate table are twenty to
a page. The menu that attaches an escrowed key still lists every token
that is not lost, so a token on another page can be chosen.
