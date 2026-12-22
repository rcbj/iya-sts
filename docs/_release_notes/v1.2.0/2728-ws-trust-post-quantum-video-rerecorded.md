---
title: "The WS-Trust post-quantum video says where each step happens and what each certificate is for"
kind: changed
issue: 2728
pr: 2730
---

The video on [WS-Trust, post-quantum on every leg, in one
video](ws-trust-post-quantum-video.md) is re-recorded. It names every move
between the iya-sts admin console and idptools.com, and a new card says what
each of the four certificates is for and why it is made where it is: Alice's
message-signing certificate and the application's decryption key pair in the
admin console, Alice's own certificate authority and her ML-KEM encryption
certificate in her browser on idptools.com. The certificate authority step now
shows the new root in idptools.com's Keys & Certificates list before Alice's
certificate is issued from it.
